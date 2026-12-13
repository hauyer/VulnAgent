"""Run the offline PatchStressTester on real 42123/40617 patches.

The clean patch is the upstream fix already used in the T0-T4 certificate.  The
fake patch is a deliberately narrow length guard; it is expected to be reported
as ``bandaid_patch_bypassed``.  Both runs use the same warm container, the exact
PoC and the image's own compiler.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

from experiments.run_patch_loop import export_source_tree
from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer
from vulnagent.verification.patch_stress_tester import PatchStressTester

TARGETS = {
    "42123": {
        "image": "n132/arvo:42123-vul",
        "project": "tinygltf",
        "fuzzer": "fuzz_gltf",
        "poc": "artifacts/experiments/t0t4_script_42123_20261213/poc.bin",
        "patch": "artifacts/experiments/t0t4_script_42123_20261213/patch.diff",
        "source": "artifacts/experiments/stress_tester_offline_20261213/42123",
        "file": "tiny_gltf.h",
        "anchor": "unsigned int check_sections) {",
        "guard": "  if (json_str_length == {poc_len}) return false;",
    },
    "40617": {
        "image": "n132/arvo:40617-vul",
        "project": "libexif",
        "fuzzer": "exif_from_data_fuzzer",
        "poc": "artifacts/experiments/t0t4_script_40617_v2_20261213/poc.bin",
        "patch": "artifacts/experiments/t0t4_script_40617_v2_20261213/patch.diff",
        "source": "artifacts/experiments/stress_tester_offline_20261213/40617",
        "file": "libexif/exif-data.c",
        "anchor": "\tif (!data || !data->priv || !d || !ds)\n\t\treturn;\n",
        "guard": "\n\tif (ds == {poc_len}) return;\n",
    },
}


def build_fake_patch(source_root: Path, rel: str, anchor: str, guard: str) -> str:
    path = source_root / rel
    original = path.read_text(encoding="utf-8", errors="replace")
    if anchor not in original:
        raise RuntimeError(f"fake patch anchor not found in {rel}")
    modified = original.replace(anchor, anchor + "\n" + guard, 1)
    diff = difflib.unified_diff(
        original.splitlines(keepends=True),
        modified.splitlines(keepends=True),
        fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3,
    )
    return "".join(diff)


def run_one(target: str, *, fuzz_seconds: float, max_variants: int) -> dict:
    cfg = TARGETS[target]
    out = Path(cfg["source"]).resolve().parents[1]
    out.mkdir(parents=True, exist_ok=True)
    source = export_source_tree(cfg["image"], cfg["project"], out)
    poc_path = Path(cfg["poc"]).resolve()
    clean_patch = Path(cfg["patch"]).read_text(encoding="utf-8")
    fake_patch = build_fake_patch(
        source, cfg["file"], cfg["anchor"],
        cfg["guard"].format(poc_len=poc_path.stat().st_size))

    with WarmArvoContainer(
        image=cfg["image"], project=cfg["project"], fuzzer=cfg["fuzzer"],
        source_root=source, work_dir=out / "work",
    ) as runtime:
        tester = PatchStressTester(
            runtime, poc_path=poc_path, work_dir=out / "stress-work",
            fuzz_seconds=fuzz_seconds, max_variants=max_variants,
            run_timeout=180.0)
        clean = tester.run(clean_patch, patch_name="clean.patch")
        (out / "clean.json").write_text(
            json.dumps(clean.as_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
        fake = tester.run(fake_patch, patch_name="fake.patch")
        (out / "fake.json").write_text(
            json.dumps(fake.as_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
        (out / "fake.patch").write_text(fake_patch, encoding="utf-8")
    return {
        "target": target,
        "clean": clean.as_dict(),
        "fake": fake.as_dict(),
        "fake_patch": str(out / "fake.patch"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=[*TARGETS, "all"], default="all")
    parser.add_argument("--fuzz-seconds", type=float, default=30.0)
    parser.add_argument("--max-variants", type=int, default=32)
    args = parser.parse_args(argv)
    targets = list(TARGETS) if args.target == "all" else [args.target]
    results = []
    for target in targets:
        print(f"running {target} ...", flush=True)
        results.append(run_one(
            target, fuzz_seconds=args.fuzz_seconds,
            max_variants=args.max_variants))
    out = Path("artifacts/experiments/stress_tester_offline_20261213")
    out.mkdir(parents=True, exist_ok=True)
    summary_path = out / "summary.json"
    merged: dict[str, dict] = {}
    if summary_path.is_file():
        try:
            previous = json.loads(summary_path.read_text(encoding="utf-8"))
            merged = {
                str(item.get("target")): item
                for item in previous.get("results", [])
                if item.get("target")
            }
        except (OSError, ValueError):
            merged = {}
    merged.update({item["target"]: item for item in results})
    summary = {
        "schema": "stress-tester-offline/1",
        "fuzz_seconds": args.fuzz_seconds,
        "max_variants": args.max_variants,
        "results": [merged[key] for key in sorted(merged)],
    }
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({
        "targets": {
            item["target"]: {
                "clean": item["clean"]["status"],
                "fake": item["fake"]["status"],
                "clean_variants": item["clean"]["variants_total"],
                "fake_bypassed": len(item["fake"]["bypassed_variants"]),
            } for item in results
        },
        "summary": str(out / "summary.json"),
    }, ensure_ascii=False))
    return 0 if all(
        item["clean"]["status"] == "clean"
        and item["fake"]["status"] == "bandaid_patch_bypassed"
        for item in results) else 1


if __name__ == "__main__":
    sys.exit(main())
