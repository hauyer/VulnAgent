"""Tiny deterministic CSV totals tool used only by the offline T0-T4 demo.

It is intentionally boring: one JSON input, one JSON summary, no network and no
third-party dependency.  The acceptance producer treats it as an opaque
`runner_fn`, so the demo exercises the same T0-T4 records as a real container
would, without claiming a container or a vulnerable target was involved.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--mode", default="correct",
                        choices=("correct", "regress", "missing"))
    args = parser.parse_args()
    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    total = sum(int(line.get("cents", 0)) for line in payload.get("lines", []))
    if args.mode == "regress":
        total += 1
    print(json.dumps({"ok": True, "total_cents": total}, sort_keys=True))
    if args.mode != "missing":
        Path(args.output).write_bytes(
            (json.dumps({"total_cents": total}, sort_keys=True) + "\n").encode("utf-8")
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
