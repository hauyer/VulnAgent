"""M1 e2e practice-target walk smoke test (fake runner, no real tools)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vulnagent.harness.process import ProcessOutcome

from experiments.research.run_practice_target import _walk


class _DispatchRunner:
    """Dispatch by argv[0]: codeql/clang++/fuzz/llvm-cov canned outputs."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    async def __call__(self, argv: list[str], timeout_s: float) -> ProcessOutcome:
        self.calls.append(list(argv))
        tool = argv[0]
        if tool == "codeql":
            # database create or analyze both succeed
            return ProcessOutcome(returncode=0, stdout="ok", stderr="", timed_out=False)
        if tool == "clang++-18":
            return ProcessOutcome(returncode=0, stdout="", stderr="", timed_out=False)
        if tool == "llvm-cov":
            export = json.dumps(
                {"data": [{"totals": {"functions": {"count": 10, "covered": 8, "percent": 80.0}}}]}
            )
            return ProcessOutcome(returncode=0, stdout=export, stderr="", timed_out=False)
        # fuzz binary: benign run, no crash
        return ProcessOutcome(returncode=0, stdout="INFO: no crash detected\n#10 DONE\n", stderr="", timed_out=False)


def test_walk_produces_manifest_and_evidence(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "x.cpp").write_text("int f(int a){return a;}\n", encoding="utf-8")
    harness = tmp_path / "fuzz_x.cpp"
    harness.write_text('extern "C" int LLVMFuzzerTestOneInput(const unsigned char* d, unsigned long s){return 0;}\n', encoding="utf-8")
    evidence_dir = tmp_path / "artifacts"
    manifest = tmp_path / "manifest.json"
    db = tmp_path / "db"
    corpus = tmp_path / "corpus"
    profile_data = tmp_path / "cov.profdata"
    profile_data.write_text("fake profile data\n", encoding="utf-8")

    args = argparse.Namespace(
        target=str(target),
        harness=str(harness),
        db=str(db),
        corpus=str(corpus),
        evidence_dir=str(evidence_dir),
        manifest=str(manifest),
        profile_data=str(profile_data),
        task_id="smoke-tinyxml2",
        language="cpp",
        fuzz_seconds=10.0,
    )
    rc = await_walk(args)
    assert rc == 0
    assert manifest.is_file()
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["task_id"] == "smoke-tinyxml2"
    assert len(data["evidence_ids"]) >= 1  # coverage evidence registered
    # pipeline ordering: db create -> analyze -> build -> run -> cov
    tools = [c[0] for c in _runner.calls]
    assert tools.index("codeql") < tools.index("clang++-18")
    assert tools.index("clang++-18") < tools.index("llvm-cov")


import asyncio  # noqa: E402

_runner = _DispatchRunner()


def await_walk(args: argparse.Namespace) -> int:
    return asyncio.run(_walk(args, runner=_runner))
