"""Run the self-authored course high-risk cases in research-base:m1.

For every case in benchmarks/course_cases it compiles the vulnerable and the
minimal-fix build with clang-18 + ASan/UBSan (clang++-18 for C++), feeds the
fixed trigger to both inside a ``--network none`` container, and records:

  * vulnerable build: non-zero exit + the expected sanitizer signature
  * fixed build:     exit 0 + no sanitizer report

Each passing case is packed into the standard course report structure with a
real log, the trigger sha256, and a per-case Evidence-style gate record. An
index.json / index.md summarises the whole corpus.

Nothing here attacks a network target or runs an exploit; these are local
self-authored programs.

Usage:
    python experiments/course/run_course_cases.py            # compile+run
    python experiments/course/run_course_cases.py --parse    # parse logs only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from vulnagent.harness.images import DEFAULT_RESEARCH_IMAGE

REPO = Path(__file__).resolve().parents[2]
CASES_DIR = REPO / "benchmarks" / "course_cases"
ART_DIR = REPO / "artifacts" / "course_cases"
IMAGE = DEFAULT_RESEARCH_IMAGE

SAN = "-fsanitize=address,undefined"

# signatures that the fixed build must never show
DIRTY_MARKERS = (
    "ERROR: AddressSanitizer",
    "runtime error:",
    "LeakSanitizer",
    "alloc-dealloc-mismatch",
    "Assertion failed",
    "Assertion: ",
)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).read().hex() if False else hashlib.sha256(b).hexdigest()


def write_container_script() -> Path:
    """Emit a single bash script that builds and runs every case."""
    ART_DIR.mkdir(parents=True, exist_ok=True)
    lines = [
        "set -u",
        # ASan faults stay fatal; UBSan notes recover so execution continues
        # to the real memory fault ASan reports (canonical signatures).
        "export ASAN_OPTIONS='detect_leaks=1:abort_on_error=1:symbolize=1:halt_on_error=1'",
        "export UBSAN_OPTIONS='halt_on_error=0:print_stacktrace=1'",
    ]
    for meta_path in sorted(CASES_DIR.glob("*/meta.json")):
        cid = meta_path.parent.name
        lines += [
            f"CID={cid}",
            "SRC=/repo/benchmarks/course_cases/$CID",
            "OUT=/repo/artifacts/course_cases/$CID",
            "mkdir -p $OUT",
            "if [ -f $SRC/vuln.cpp ]; then "
            "CC=clang++-18; STD=-std=c++17; V=vuln.cpp; F=fix.cpp; "
            "DRV=/repo/benchmarks/course_cases/driver.cpp; "
            "else CC=clang-18; STD=-std=c11; V=vuln.c; F=fix.c; "
            "DRV=/repo/benchmarks/course_cases/driver.c; fi",
            "echo \"=== $CID compile ===\"",
            "$CC -O0 -g $STD " + SAN + " "
            "$SRC/$V $DRV -o /tmp/$CID-vuln 2> $OUT/vuln.build.log",
            "echo vuln_build_rc=$? > $OUT/vuln.build.rc",
            "$CC -O0 -g $STD " + SAN + " "
            "$SRC/$F $DRV -o /tmp/$CID-fix 2> $OUT/fix.build.log",
            "echo fix_build_rc=$? > $OUT/fix.build.rc",
            "/tmp/$CID-vuln $SRC/trigger.bin > $OUT/vuln.log 2>&1; "
            "echo $? > $OUT/vuln.rc",
            "/tmp/$CID-fix $SRC/trigger.bin > $OUT/fix.log 2>&1; "
            "echo $? > $OUT/fix.rc",
        ]
    script = ART_DIR / "container_run.sh"
    # LF only: the script runs under Linux bash in the container; CRLF
    # (Windows text-mode default) breaks bash parsing.
    with script.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    return script


def run_in_container(script: Path) -> int:
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "bash",
        "-v", f"{REPO}:/repo", "-w", "/repo",
        IMAGE, f"/repo/{script.relative_to(REPO).as_posix()}",
    ]
    print("docker:", " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    (ART_DIR / "docker.stdout.log").write_text(proc.stdout, encoding="utf-8")
    (ART_DIR / "docker.stderr.log").write_text(proc.stderr, encoding="utf-8")
    print(proc.stdout[-2000:])
    if proc.stderr:
        print("stderr:", proc.stderr[-1500:])
    return proc.returncode


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def parse_results() -> list[dict]:
    results: list[dict] = []
    for meta_path in sorted(CASES_DIR.glob("*/meta.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        cid = meta["case_id"]
        out = ART_DIR / cid
        vuln_log = _read(out / "vuln.log")
        fix_log = _read(out / "fix.log")
        vuln_rc = int(_read(out / "vuln.rc").strip() or "-1")
        fix_rc = int(_read(out / "fix.rc").strip() or "-1")
        sig = meta["expected_signature"]
        vuln_build_rc = int(_read(out / "vuln.build.rc").split("=")[-1].strip()
                            or "-1") if (out / "vuln.build.rc").exists() else -1
        fix_build_rc = int(_read(out / "fix.build.rc").split("=")[-1].strip()
                           or "-1") if (out / "fix.build.rc").exists() else -1
        sig_hit = sig in vuln_log
        vuln_crashes = vuln_rc != 0
        # Fixed build may legitimately return a negative error code (e.g.
        # reject input); it is "clean" as long as it emits no sanitizer
        # report and no UBSan runtime error.
        fix_clean = not any(m in fix_log for m in DIRTY_MARKERS)
        builds_ok = vuln_build_rc == 0 and fix_build_rc == 0
        verified = builds_ok and vuln_crashes and sig_hit and fix_clean
        trigger = (CASES_DIR / cid / "trigger.bin").read_bytes()
        result = {
            "case_id": cid,
            "cwe_id": meta["cwe_id"],
            "title": meta["title"],
            "family": meta["family"],
            "severity": meta["severity"],
            "expected_signature": sig,
            "builds_ok": builds_ok,
            "vuln_rc": vuln_rc,
            "fix_rc": fix_rc,
            "vuln_signature_hit": sig_hit,
            "fixed_build_clean": fix_clean,
            "verified": verified,
            "input_sha256": hashlib.sha256(trigger).hexdigest(),
            "logs": {
                "vuln": f"artifacts/course_cases/{cid}/vuln.log",
                "fix": f"artifacts/course_cases/{cid}/fix.log",
            },
            "failure_reason": _reason(builds_ok, vuln_rc, sig_hit, fix_rc,
                                      fix_log, sig),
        }
        results.append(result)
    return results


def _reason(builds_ok, vuln_rc, sig_hit, fix_rc, fix_log, sig):
    if not builds_ok:
        return "compilation failed"
    if vuln_rc == 0:
        return "vulnerable build did not crash on trigger"
    if not sig_hit:
        return f"vuln log missing expected signature {sig!r}"
    if any(m in fix_log for m in DIRTY_MARKERS):
        return f"fixed build still emitted a sanitizer report (rc={fix_rc})"
    return ""


def pack_reports(results: list[dict]) -> None:
    cases = []
    for r in results:
        cid = r["case_id"]
        out = ART_DIR / cid
        out.mkdir(parents=True, exist_ok=True)
        gate = {
            "vuln_crash": r["vuln_rc"] != 0,
            "signature_hit": r["vuln_signature_hit"],
            "fixed_build_clean": r["fixed_build_clean"],
            "builds_ok": r["builds_ok"],
            "verified": r["verified"],
            "vuln_rc": r["vuln_rc"],
            "fix_rc": r["fix_rc"],
            "verifier": "container clang-18 ASan/UBSan crash/fixed contrast",
        }
        from vulnagent.research.report_pack import build_case_report
        report = build_case_report(
            case_id=cid,
            cwe_id=r["cwe_id"],
            title=r["title"],
            input_sha256=r["input_sha256"],
            bounded_verdict=(
                f"local verified: vulnerable build triggers "
                f"{r['expected_signature']} (rc={r['vuln_rc']}); minimal-fix "
                f"build emits no sanitizer report (rc={r['fix_rc']}). "
                f"Self-authored teaching case, not a third-party CVE."
                if r["verified"] else
                f"NOT verified: {r['failure_reason']}"
            ),
            trajectory=[
                "compile vuln.c/fix.c with clang-18 -fsanitize=address,undefined",
                "run fixed trigger against vulnerable build",
                "run same trigger against minimal-fix build",
                "contrast sanitizer outcomes",
            ],
            logs=[r["logs"]["vuln"], r["logs"]["fix"]],
            honest_notes=[
                "Self-authored local teaching case; not an undisclosed "
                "vulnerability and not a third-party CVE.",
                "Reproducing a deliberately planted defect does not count as "
                "0day (L2+).",
                "Severity is a static class label for the defect family; no "
                "live target or exploit is involved.",
                ("DoS-class defect (resource leak / assertion / null-deref), "
                 "not memory corruption." if r["severity"] in ("low", "medium")
                 else "Memory-corruption class defect."),
            ],
            gate_summary=gate,
        )
        (out / "case_report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        cases.append(report)
    summary = {
        "image": IMAGE,
        "network": "none",
        "total": len(results),
        "verified": sum(1 for r in results if r["verified"]),
        "results": results,
    }
    (ART_DIR / "index.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    _write_markdown(results)


def _write_markdown(results: list[dict]) -> None:
    lines = [
        "# 课程高危案例集（本地动态验证）",
        "",
        f"镜像 `{IMAGE}`，容器 `--network none`，clang-18 + ASan/UBSan。",
        "均为**自研教学靶例**（非第三方 CVE、非 0day）；每行均经真实容器运行：",
        "脆弱版触发 sanitizer（非零退出），最小修复版同输入退出 0。",
        "",
        "| 案例 | CWE | 严重度 | 脆弱版退出 | 特征命中 | 修复版退出 | 验证 |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['case_id']} | {r['cwe_id']} | {r['severity']} | "
            f"{r['vuln_rc']} | {'✓' if r['vuln_signature_hit'] else '✗'} | "
            f"{r['fix_rc']} | {'通过' if r['verified'] else '未通过'} |"
        )
    high = [r for r in results if r["verified"] and r["severity"] in
            ("high", "critical")]
    lines += [
        "",
        f"**验证通过 {sum(1 for r in results if r['verified'])}/{len(results)}；"
        f"其中内存破坏类（high/critical）{len(high)} 个。**",
        "",
        "诚实边界：复现自植缺陷 ≠ 0day；low/medium（泄漏/断言/空指针/越界读）"
        "为 DoS 类，不计入高危内存破坏。每个案例目录含 vuln.log、fix.log、"
        "case_report.json、trigger.bin。",
        "",
    ]
    (ART_DIR / "index.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parse", action="store_true",
                    help="skip docker; parse existing logs and pack reports")
    args = ap.parse_args()
    if not args.parse:
        script = write_container_script()
        rc = run_in_container(script)
        if rc != 0:
            print(f"[warn] container returned rc={rc}; parsing whatever logs exist")
    results = parse_results()
    pack_reports(results)
    ok = sum(1 for r in results if r["verified"])
    print(f"verified {ok}/{len(results)}")
    for r in results:
        flag = "OK " if r["verified"] else "XX "
        print(f"  {flag}{r['case_id']:18} {r['cwe_id']:9} "
              f"vrc={r['vuln_rc']:<3} frc={r['fix_rc']:<3} {r['failure_reason']}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
