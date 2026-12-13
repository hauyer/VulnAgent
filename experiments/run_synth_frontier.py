"""Compile three synthetic C targets and run the three-round frontier loop.

Everything runs inside the locally available ``n132/arvo:42123-vul`` image with
``--network=none --pull=none``.  The pure-libFuzzer leg and the frontier leg use
the same compiled target; the only difference is real probe observations feeding
the next candidate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from vulnagent.research.frontier_delta_verifier import (  # noqa: E402
    FrontierDeltaVerifier,
    looks_like_crash,
)
from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer  # noqa: E402

BASE = ROOT / "artifacts" / "experiments" / "synth_frontier_20261213"
TARGETS = BASE / "targets"
_STAGE_RE = re.compile(r"VA_FRONTIER\s+.*?stage=(\d+)\s*(.*)")


def _parse_probe(output: str) -> dict[str, Any]:
    stages: list[int] = []
    events: list[dict[str, Any]] = []
    for line in str(output or "").splitlines():
        match = _STAGE_RE.search(line)
        if not match:
            continue
        stage = int(match.group(1))
        stages.append(stage)
        event: dict[str, Any] = {"stage": stage}
        for token in match.group(2).split():
            if "=" in token:
                key, value = token.split("=", 1)
                event[key] = value
        events.append(event)
    return {
        "stage": max(stages) if stages else -1,
        "stages": stages,
        "events": events,
        "output_tail": str(output or "")[-2500:],
    }


class SynthRunner:
    def __init__(self, runtime: WarmArvoContainer, *, fuzz_seconds: float) -> None:
        self.runtime = runtime
        self.fuzz_seconds = max(1.0, float(fuzz_seconds))

    def compile(self, name: str, source: Path) -> dict[str, Any]:
        self.runtime.put_bytes(f"targets/{source.name}", source.read_bytes())
        fuzz = self.runtime.exec(
            "clang -g -O1 -fno-omit-frame-pointer "
            "-fsanitize=fuzzer,address,undefined "
            f"/ws/targets/{source.name} -o /ws/{name}_fuzz", timeout=300.0)
        probe = self.runtime.exec(
            "clang -DVA_FRONTIER -g -O1 -fno-omit-frame-pointer "
            "-fsanitize=address,undefined "
            f"/ws/targets/{source.name} -o /ws/{name}_probe", timeout=300.0)
        return {
            "target": name,
            "source": source.name,
            "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "fuzz_compile_rc": fuzz.rc,
            "fuzz_compile_ok": fuzz.ok,
            "probe_compile_rc": probe.rc,
            "probe_compile_ok": probe.ok,
            "compile_log_tail": (fuzz.output + "\n" + probe.output)[-3000:],
        }

    def probe(self, name: str, candidate: bytes) -> dict[str, Any]:
        self.runtime.put_bytes(f"candidates/{name}.bin", candidate)
        result = self.runtime.exec(
            f"VA_FRONTIER=1 /ws/{name}_probe /ws/candidates/{name}.bin",
            timeout=30.0)
        parsed = _parse_probe(result.output)
        parsed.update({"rc": result.rc, "timed_out": result.timed_out})
        return parsed

    def execute(self, name: str, candidate: bytes) -> dict[str, Any]:
        self.runtime.put_bytes(f"candidates/{name}.bin", candidate)
        result = self.runtime.exec(
            f"/ws/{name}_fuzz /ws/candidates/{name}.bin", timeout=30.0)
        return {
            "rc": result.rc,
            "timed_out": result.timed_out,
            "crashed": looks_like_crash(result.output, result.rc, result.timed_out),
            "log_tail": result.output[-2000:],
        }

    def pure_fuzz(self, name: str) -> dict[str, Any]:
        corpus = self.runtime.work_dir / f"corpus_{name}"
        if corpus.exists():
            import shutil
            shutil.rmtree(corpus)
        corpus.mkdir(parents=True, exist_ok=True)
        (corpus / "seed").write_bytes(b"\x00")
        result = self.runtime.exec(
            f"/ws/{name}_fuzz -max_total_time={int(self.fuzz_seconds)} "
            f"-use_value_profile=0 -rss_limit_mb=2048 -timeout=10 "
            f"/ws/corpus_{name}",
            timeout=self.fuzz_seconds + 60.0)
        return {
            "seconds": self.fuzz_seconds,
            "rc": result.rc,
            "timed_out": result.timed_out,
            "crashed": looks_like_crash(result.output, result.rc, result.timed_out),
            "log_tail": result.output[-3000:],
        }


def _fnv1a64(data: bytes) -> int:
    value = 1469598103934665603
    for byte in data:
        value ^= byte
        value = (value * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value


_AUTH_MAGIC = bytes.fromhex("91b592f0ed3d0ab06ba23a19041d346bb3128b224305d524ae39753d0761d66b3a091fc891ad8450023104fd21a22ccc29d96445de1680ebd27ad2c5ba87f3bc")
_AUTH_NESTED = bytes.fromhex("fdb5262d36e85eec762f2893284a5f64ad332435e6dc2e01c03fd6782c5b447532dfe50499db3fd630bade783dae081caa4e6894feb8680916a0dd3fbf678ebb")
_AUTH_STATE = bytes.fromhex("83672b25fdc43e3856bd86aa40772ca6de305105f06133ec2e8cd0b76ef516024ef97dca04e228b2905a287c4493262f2740358061ee14bc043b35719a4c5efe")


def _pad(candidate: bytes) -> bytes:
    return candidate + b"\x00" * (65536 - len(candidate))


def _solver(name: str):
    def solve(round_index: int, observation: dict[str, Any]) -> bytes | None:
        if name == "magic_crc":
            payload = b"\x00" * 16
            gate = struct.pack("<Q", _fnv1a64(payload))
            header = b"MAGC" + gate
            if round_index == 1:
                return _pad(b"MAGC")
            if round_index == 2:
                return _pad(header + struct.pack("<I", 0)
                        + struct.pack("<I", len(payload)) + _AUTH_MAGIC + payload)
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            return _pad(header + struct.pack("<I", crc)
                    + struct.pack("<I", len(payload)) + _AUTH_MAGIC + payload)
        if name == "nested_tlv":
            if round_index == 1:
                return _pad(bytes([1, 0, 0]))
            if round_index == 2:
                payload = b"A" * 8
                return _pad(bytes([1, 0xF8, 0xFF, 2, 8, 0]) + _AUTH_NESTED + payload
                        + struct.pack("<Q", _fnv1a64(payload)))
            payload = b"A" * 9
            return _pad(bytes([1, 0xFF, 0xFF, 2, 9, 0]) + _AUTH_NESTED + payload
                    + struct.pack("<Q", _fnv1a64(payload)))
        if name == "state_machine":
            if round_index == 1:
                return _pad(b"S1")
            if round_index == 2:
                return _pad(b"S1S2S3")
            payload = b"A" * 5
            return _pad(b"S1S2S3" + bytes([len(payload)]) + _AUTH_STATE + payload
                    + struct.pack("<Q", _fnv1a64(payload)))
        return None
    return solve


def run_target(runner: SynthRunner, name: str, source: Path) -> dict[str, Any]:
    compile_result = runner.compile(name, source)
    record: dict[str, Any] = {"target": name, **compile_result}
    if not compile_result["fuzz_compile_ok"] or not compile_result["probe_compile_ok"]:
        record["status"] = "compile_failed"
        return record
    record["pure_fuzz"] = runner.pure_fuzz(name)
    verifier = FrontierDeltaVerifier(
        probe=lambda candidate: runner.probe(name, candidate),
        solve=_solver(name),
        execute=lambda candidate: runner.execute(name, candidate),
        max_rounds=3,
    )
    frontier = verifier.run(b"")
    record["frontier"] = frontier
    record["status"] = (
        "done" if not record["pure_fuzz"]["crashed"] and frontier["crashed"]
        else "failed")
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fuzz-seconds", type=float, default=60.0)
    parser.add_argument("--image", default="n132/arvo:42123-vul")
    parser.add_argument("--out", default=str(BASE / "summary.json"))
    args = parser.parse_args()

    source_root = BASE / "source" / "synthproj"
    source_root.mkdir(parents=True, exist_ok=True)
    work_dir = BASE / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    (source_root / "README.txt").write_text(
        "Synthetic target mount; no vendor source is used.\n", encoding="utf-8")
    runtime = WarmArvoContainer(
        image=args.image,
        project="synthproj",
        fuzzer="fuzz_gltf",
        source_root=source_root,
        work_dir=work_dir,
    )
    targets = ("magic_crc", "nested_tlv", "state_machine")
    summary: dict[str, Any] = {
        "schema": "synth-frontier/1",
        "image": args.image,
        "fuzz_seconds": args.fuzz_seconds,
        "targets": {},
    }
    try:
        runtime.start()
        runner = SynthRunner(runtime, fuzz_seconds=args.fuzz_seconds)
        for name in targets:
            summary["targets"][name] = run_target(
                runner, name, TARGETS / f"{name}.c")
    finally:
        runtime.close()
    summary["pure_fuzz_crashes"] = sum(
        1 for item in summary["targets"].values()
        if item.get("pure_fuzz", {}).get("crashed"))
    summary["frontier_crashes"] = sum(
        1 for item in summary["targets"].values()
        if item.get("frontier", {}).get("crashed"))
    summary["all_pure_fuzz_missed"] = summary["pure_fuzz_crashes"] == 0
    summary["all_frontier_crashed"] = summary["frontier_crashes"] == len(targets)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(json.dumps({
        "pure_fuzz_crashes": summary["pure_fuzz_crashes"],
        "frontier_crashes": summary["frontier_crashes"],
        "targets": {
            key: {
                "pure_fuzz": value.get("pure_fuzz", {}).get("crashed"),
                "frontier": value.get("frontier", {}).get("crashed"),
                "rounds": value.get("frontier", {}).get("rounds_attempted"),
            }
            for key, value in summary["targets"].items()
        },
        "out": args.out,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
