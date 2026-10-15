"""Container-side trusted runner for an LLM-produced structural mutator.

This script runs INSIDE the isolated research container (``--network none``,
CPU/memory/PID capped). It is the ONLY place that ever ``exec``s the model
output; the host already AST-validated that the script defines a single
``mutate(data: bytes) -> bytes`` function with no disallowed imports/calls.

Unlike :mod:`run_seed_script` (which asks the LLM for a static list[bytes] of
seeds), this runner applies the LLM's mutator to every file in an existing
corpus directory and writes the transformed bytes to a new output corpus
directory. The fuzzer then folds those mutated variants back in.

Usage (container side):
    python3 experiments/research/run_mutator_script.py <script_path> <in_dir> <out_dir>

Prints one JSON object on stdout:
    {input_files, output_files, bytes_total, errors}
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MAX_OUTPUT_FILES = 128
MAX_BYTES_TOTAL = 1 << 20  # 1 MiB cap
MAX_SEED_BYTES = 65536


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(json.dumps({
            "error": "usage: run_mutator_script.py <script> <in_dir> <out_dir>"
        }))
        return 2
    script_path = Path(argv[1])
    in_dir = Path(argv[2])
    out_dir = Path(argv[3])
    if not script_path.exists():
        print(json.dumps({"error": f"script not found: {script_path}"}))
        return 2
    if not in_dir.is_dir():
        print(json.dumps({"error": f"input corpus not a directory: {in_dir}"}))
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)

    # Trusted in-container exec. The host already rejected disallowed
    # imports/calls; the container has no network and no broad mounts.
    namespace: dict = {}
    try:
        exec(compile(script_path.read_text(encoding="utf-8"), str(script_path),
                      "exec"), namespace)
        mutate = namespace.get("mutate")
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({
            "input_files": 0, "output_files": 0, "bytes_total": 0,
            "errors": [f"load: {type(exc).__name__}: {exc}"],
        }))
        return 1

    if not callable(mutate):
        print(json.dumps({
            "input_files": 0, "output_files": 0, "bytes_total": 0,
            "errors": ["mutate() not defined"],
        }))
        return 1

    seeds = sorted(p for p in in_dir.iterdir() if p.is_file())
    written = 0
    bytes_total = 0
    errors: list[str] = []
    for src in seeds:
        if written >= MAX_OUTPUT_FILES or bytes_total >= MAX_BYTES_TOTAL:
            break
        try:
            data = src.read_bytes()
            new_data = mutate(data)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{src.name}: {type(exc).__name__}: {exc}")
            continue
        if not isinstance(new_data, (bytes, bytearray)):
            errors.append(
                f"{src.name}: mutate() returned {type(new_data).__name__}, "
                "expected bytes"
            )
            continue
        new_data = bytes(new_data)[:MAX_SEED_BYTES]
        if not new_data:
            errors.append(f"{src.name}: empty output; skipped")
            continue
        (out_dir / f"mut-{src.name}").write_bytes(new_data)
        written += 1
        bytes_total += len(new_data)

    print(json.dumps({
        "input_files": len(seeds),
        "output_files": written,
        "bytes_total": bytes_total,
        "errors": errors,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
