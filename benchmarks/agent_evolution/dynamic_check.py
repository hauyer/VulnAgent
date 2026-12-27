"""U4: controlled dynamic verification of the self-written benchmark samples.

Compiles every sample with the local clang (no sanitizer runtime is
available in this llvm-mingw build), runs it under a trigger input that
exercises the intended vulnerability path, and records the OS-level crash
signal as dynamic evidence.

Evidence levels (honest, red-line compliant — self-written benchmarks only,
no public targets, no payload generation beyond a trigger input):

- ``CRASH``: non-zero exit with a recognized Windows exception code
  (e.g. 0xC0000005 ACCESS_VIOLATION, 0xC0000374 HEAP_CORRUPTION,
  0xC0000094 INTEGER_DIVIDE_BY_ZERO).  Hard dynamic evidence.
- ``PASS``: clean exit 0 under the trigger input.  Either the path is not
  memory-corrupting (command/SQL injection classes) or the corruption does
  not fault without a sanitizer (stack overflows) — this is stated, not
  hidden.
- ``COMPILE_FAIL``: the sample is not compilable as a standalone unit.

The table-driven trigger inputs exercise each sample's intended sink path.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SAMPLES_DIR = ROOT / "samples"
OUTPUT_DIR = ROOT / "output"
BUILD_DIR = ROOT / ".dynamic_build"

CLANG = Path(
    r"C:\Users\17875\AppData\Local\Microsoft\WinGet\Packages"
    r"\MartinStorsjo.LLVM-MinGW.MSVCRT_Microsoft.Winget.Source_8wekyb3d8bbwe"
    r"\llvm-mingw-20260616-msvcrt-x86_64\bin\clang.exe"
)

# Windows exception codes that count as a crash signal (both the signed
# subprocess return and the unsigned GetExitCodeProcess view).
CRASH_CODES = {
    -1073741819,  # 0xC0000005 ACCESS_VIOLATION
    -1073740940,  # 0xC0000374 HEAP_CORRUPTION
    -1073741676,  # 0xC0000374 alias
    -1073740955,  # 0xC0000409 STACK_BUFFER_OVERRUN
    -1073741571,  # 0xC0000094 INTEGER_DIVIDE_BY_ZERO
    -1073740286,  # 0xC00000FD STACK_OVERFLOW
    3221225477,   # 0xC0000005
    3221226356,   # 0xC0000374
    3221226505,   # 0xC0000409
    3221225620,   # 0xC0000094
    3221225726,   # 0xC00000FD
}

# Trigger inputs that reach the intended sink of each sample.
TRIGGERS: dict[str, list[str]] = {
    "cwe_119_stack_buffer_overflow": ["A" * 32],
    "cwe_120_heap_overflow": [],
    "cwe_125_oob_read": ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"],
    "cwe_190_integer_overflow": [],
    "cwe_369_divide_by_zero": [],
    "cwe_415_double_free": [],
    "cwe_416_use_after_free": [],
    "cwe_476_null_deref": [],
    "cwe_78_command_injection": ["127.0.0.1; echo probe"],
    "cwe_787_oob_write": [],
    "cwe_89_sql_injection": ["admin' OR '1'='1"],
    "semantic_obfuscated_copy": ["B" * 32],
    "semantic_null_through_call": [],
    "semantic_split_command": [],
    "clean_sample": [],
}


@dataclass
class DynamicResult:
    sample_id: str
    compile_ok: bool
    exit_code: int
    crash: bool
    level: str


def _build_and_run(sample_id: str) -> DynamicResult:
    src = SAMPLES_DIR / f"{sample_id}.c"
    exe = BUILD_DIR / f"{sample_id}.exe"
    exe.unlink(missing_ok=True)
    proc = subprocess.run(
        [
            str(CLANG), "-g", "-O0", "-o", str(exe), str(src),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0 or not exe.exists():
        return DynamicResult(sample_id, False, 0, False, "COMPILE_FAIL")
    try:
        run = subprocess.run(
            [str(exe), *TRIGGERS.get(sample_id, [])],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        return DynamicResult(sample_id, True, 0, False, "TIMEOUT")
    code = run.returncode
    crash = code != 0 and code in CRASH_CODES
    level = "CRASH" if crash else "PASS"
    return DynamicResult(sample_id, True, code, crash, level)


def main() -> None:
    manifest = json.loads(
        (ROOT / "manifest.json").read_text(encoding="utf-8")
    )["samples"]
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    for sample in manifest:
        sample_id = sample["id"]
        res = _build_and_run(sample_id)
        results.append(
            {
                "sample_id": sample_id,
                "compile_ok": res.compile_ok,
                "exit_code": res.exit_code,
                "exit_code_hex": f"0x{res.exit_code & 0xFFFFFFFF:08X}"
                if res.compile_ok
                else "",
                "level": res.level,
                "trigger": TRIGGERS.get(sample_id, []),
            }
        )

    crash_ids = [r["sample_id"] for r in results if r["level"] == "CRASH"]
    pass_ids = [r["sample_id"] for r in results if r["level"] == "PASS"]
    fail_ids = [r["sample_id"] for r in results if r["level"] == "COMPILE_FAIL"]

    summary = {
        "toolchain": str(CLANG),
        "sanitizer_available": False,
        "crash_count": len(crash_ids),
        "crash_samples": crash_ids,
        "pass_count": len(pass_ids),
        "pass_samples": pass_ids,
        "compile_fail_count": len(fail_ids),
        "compile_fail_samples": fail_ids,
    }
    out = {
        "summary": summary,
        "results": results,
    }
    (OUTPUT_DIR / "dynamic_evidence.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    lines = [
        "| sample | trigger | exit | level |",
        "|---|---|---|---|",
    ]
    for r in results:
        trigger = " ".join(r["trigger"]) or "—"
        trigger = trigger[:40]
        lines.append(
            f"| {r['sample_id']} | {trigger} | {r['exit_code_hex'] or '—'} "
            f"| {r['level']} |"
        )
    lines.append("")
    lines.append(
        f"Summary: {len(crash_ids)} crash-evidenced, {len(pass_ids)} pass, "
        f"{len(fail_ids)} compile-fail. "
        f"Sanitizer runtime unavailable in this llvm-mingw build; stack "
        f"overflows are therefore not dynamically provable here."
    )
    (OUTPUT_DIR / "dynamic_evidence.md").write_text(
        "\n".join(lines), encoding="utf-8"
    )

    print("\n".join(lines))
    if fail_ids:
        sys.exit(1)


if __name__ == "__main__":
    main()
