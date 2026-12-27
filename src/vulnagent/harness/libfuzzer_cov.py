"""Extract libFuzzer edge-coverage snapshot from a fuzz.log (WP7).

Parses the last ``cov: N ft: M`` pulse plus the ``stat::`` summary lines,
so the research loop can record whether edge coverage actually grew and
where it saturated.  Pure text parsing: no runtime required.
"""

from __future__ import annotations

import re
from pathlib import Path

_COV_PULSE = re.compile(r"cov:\s*(\d+)\s+ft:\s*(\d+)")
_STAT = re.compile(r"^stat::(?P<key>[a-z_]+):\s*(?P<value>\S+)", re.MULTILINE)


def parse_libfuzzer_cov(log_text: str) -> dict[str, object]:
    """Return a coverage snapshot dict (empty fields when log is unusable)."""
    cov = ft = None
    for match in _COV_PULSE.finditer(log_text):
        cov = int(match.group(1))
        ft = int(match.group(2))
    stats: dict[str, str] = {}
    for match in _STAT.finditer(log_text):
        stats[match.group("key")] = match.group("value")
    return {
        "cov": cov,
        "ft": ft,
        "executed_units": int(stats.get("number_of_executed_units", 0) or 0),
        "new_units_added": int(stats.get("new_units_added", 0) or 0),
        "exec_per_sec": float(stats.get("average_exec_per_sec", 0) or 0),
        "peak_rss_mb": float(stats.get("peak_rss_mb", 0) or 0),
        "saturated": bool(cov is not None),
    }


def snapshot_log_file(log_path: Path) -> dict[str, object]:
    if not log_path.exists():
        return {"log": str(log_path), "error": "missing"}
    data = parse_libfuzzer_cov(log_path.read_text(encoding="utf-8", errors="replace"))
    data["log"] = str(log_path)
    return data
