"""Container-side trusted runner for an LLM-produced input generator script.

This script runs INSIDE the isolated research container (``--network none``,
CPU/memory/PID capped). It is the ONLY place that ever ``exec``s the model
output; the host only does AST validation. It imports the user's ``generate()``
and writes the returned ``list[bytes]`` into a corpus directory.

Usage (container side):
    python3 experiments/research/run_seed_script.py <script_path> <out_dir>

Prints one JSON object on stdout: {seeds, bytes_total, errors}.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MAX_SEEDS = 64
MAX_BYTES_TOTAL = 1 << 20  # 1 MiB corpus cap
MAX_SEED_BYTES = 65536


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(json.dumps({"error": "usage: run_seed_script.py <script> <out_dir>"}))
        return 2
    script_path = Path(argv[1])
    out_dir = Path(argv[2])
    if not script_path.exists():
        print(json.dumps({"error": f"script not found: {script_path}"}))
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)

    namespace: dict = {}
    try:
        # Trusted in-container exec. The host already rejected disallowed
        # imports/calls; the container has no network and no broad mounts.
        exec(compile(script_path.read_text(encoding="utf-8"), str(script_path), "exec"), namespace)
        result = namespace.get("generate")()
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"seeds": 0, "bytes_total": 0, "errors": [f"{type(exc).__name__}: {exc}"]}))
        return 1

    if not isinstance(result, (list, tuple)):
        print(json.dumps({"seeds": 0, "bytes_total": 0,
                          "errors": ["generate() did not return a list/tuple"]}))
        return 1

    written = 0
    bytes_total = 0
    errors: list[str] = []
    for i, item in enumerate(result):
        if written >= MAX_SEEDS or bytes_total >= MAX_BYTES_TOTAL:
            break
        if not isinstance(item, (bytes, bytearray)):
            errors.append(f"item {i} not bytes ({type(item).__name__}); skipped")
            continue
        data = bytes(item)[:MAX_SEED_BYTES]
        if not data:
            continue
        (out_dir / f"llm-seed-{written:03d}").write_bytes(data)
        written += 1
        bytes_total += len(data)

    print(json.dumps({"seeds": written, "bytes_total": bytes_total,
                      "errors": errors}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
