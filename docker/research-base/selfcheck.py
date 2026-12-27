#!/usr/bin/env python3
"""Image self-check (M0 acceptance gate).

Assertions:
  - clang-18 present and supports -fsanitize=address,undefined,fuzzer
  - python imports vatools, pyyaml, httpx, networkx, ipykernel
  - jq / ripgrep / gdb present
  (nsjail is not in noble's repos; container isolation parameters
  --cap-drop ALL / no-new-privileges / --network none / --pids-limit
  replace it as defense-in-depth.)

Exit 0 only when every assertion passes (M0 acceptance command).
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys


def _bin(name: str) -> str | None:
    return shutil.which(name)


def _step(name: str, ok: bool, detail: str = "") -> bool:
    mark = "OK " if ok else "FAIL"
    print(f"[{mark}] {name}{(' - ' + detail) if detail else ''}")
    return ok


def main() -> int:
    ok = True

    clang = _bin("clang-18")
    ok &= _step("clang-18 present", clang is not None, clang or "")
    if clang:
        try:
            probe = subprocess.run(
                [clang, "-fsanitize=address,undefined,fuzzer", "-x", "c", "-", "-o", "/tmp/_probe"],
                input="int LLVMFuzzerTestOneInput(const unsigned char* d, unsigned long s){return 0;}\n",
                capture_output=True,
                text=True,
                timeout=60,
            )
            ok &= _step(
                "clang-18 supports ASan+UBSan+libFuzzer",
                probe.returncode == 0,
                probe.stderr.splitlines()[-1] if probe.stderr else "",
            )
        except subprocess.TimeoutExpired:
            ok &= _step("clang-18 supports ASan+UBSan+libFuzzer", False, "probe timed out")

    for name, module in (
        ("jq", None),
        ("rg", None),
        ("gdb", None),
        ("vatools", "vatools"),
        ("pyyaml", "yaml"),
        ("httpx", "httpx"),
        ("networkx", "networkx"),
        ("ipykernel", "ipykernel"),
    ):
        if module is not None:
            found = importlib.util.find_spec(module) is not None
            ok &= _step(f"python import {module}", found)
        else:
            found = _bin(name) is not None
            ok &= _step(f"binary {name}", found, _bin(name) or "")

    if ok:
        print("\nSELFCHECK PASS")
        return 0
    print("\nSELFCHECK FAIL", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
