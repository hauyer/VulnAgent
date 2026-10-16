"""CLI smoke test: stage 1+2 end-to-end on a local synthetic target, no docker."""
from __future__ import annotations

import json
from pathlib import Path

from vulnagent.automation.cli import run_pipeline


def test_cli_no_execute_writes_outputs(tmp_path: Path):
    proj = tmp_path / "libx-1.0"
    (proj / "include").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "include" / "libx.h").write_text(
        "x_ctx *x_open(const uint8_t *data, size_t size);\n"
        "int x_parse(x_ctx *ctx, const uint8_t *buf, size_t len);\n",
        encoding="utf-8",
    )
    (proj / "src" / "libx.c").write_text("int x_parse(void *c,const void *b,int l){return 0;}\n", encoding="utf-8")
    (proj / "CMakeLists.txt").write_text("project(libx C)\n", encoding="utf-8")

    out = tmp_path / "auto_libx"
    rc = run_pipeline(["--target", str(proj), "--out", str(out)])
    assert rc == 0
    verdict = json.loads((out / "verdict.json").read_text(encoding="utf-8"))
    assert verdict["stages"]["ingest"]["ok"] is True
    assert verdict["stages"]["harness"]["ok"] is True
    assert verdict["stages"]["episodes"]["status"] == "deferred (pass --execute to run docker)"
    assert (out / "conclusion.md").is_file()
    assert (out / "workspace" / "harness" / "build.sh").is_file()
    assert (out / "workspace" / "harness" / "build_fixed.sh").is_file()
    # Shell scripts must be LF (dash rejects CRLF)
    sh_bytes = (out / "workspace" / "harness" / "build.sh").read_bytes()
    assert b"\r" not in sh_bytes
    # Single canonical source layout: out/workspace/src, not workspace/workspace/src
    assert (out / "workspace" / "src" / "CMakeLists.txt").is_file()
    assert not (out / "workspace" / "workspace").exists()
    # No CVE id anywhere in run-side artifacts.
    blob = (out / "verdict.json").read_text(encoding="utf-8") + (out / "conclusion.md").read_text(encoding="utf-8")
    assert "CVE-" not in blob
