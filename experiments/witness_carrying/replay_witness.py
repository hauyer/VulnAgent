"""Deterministic witness replay in a fresh offline WarmArvoContainer.

This tool rebuilds the patched binary from the original source snapshot and
patch diff, injects one SHA-256-verified witness input, and records the observed
sanitizer outcome. ``--repeat 2`` performs two independent container runs (each
with its own work directory and build) to test replay stability.

It never pulls images, never calls a remote model, and only writes under the
requested ``--out-dir`` (recommended: ``artifacts/...``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer

SANITIZER_KINDS = (
    "heap-buffer-overflow",
    "heap-use-after-free",
    "stack-buffer-overflow",
    "global-buffer-overflow",
    "stack-use-after-return",
    "stack-use-after-scope",
    "SEGV",
    "LeakSanitizer",
    "detected memory leaks",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_replay_output(returncode: int | None, output: str, expected: Sequence[str] | None = None) -> dict[str, Any]:
    text = str(output or "")
    kinds = [kind for kind in SANITIZER_KINDS if kind in text]
    summary = ""
    for line in text.splitlines():
        if "SUMMARY:" in line and ("Sanitizer" in line or "runtime error" in line):
            summary = line.strip()
            break
    expected_list = [str(item) for item in (expected or []) if str(item)]
    expected_matched = bool(expected_list) and any(item in text for item in expected_list) if expected_list else None
    sanitizer_detected = bool(kinds) or "AddressSanitizer" in text or "LeakSanitizer" in text
    return {
        "returncode": returncode,
        "sanitizer_detected": sanitizer_detected,
        "crash_kinds": kinds,
        "summary": summary,
        "expected_markers": expected_list,
        "expected_matched": expected_matched,
        "output_tail": text[-4000:],
    }


def _expected_markers_from_record(record: Mapping[str, Any]) -> list[str]:
    stress = record.get("stress") or {}
    layer_b = stress.get("layer_b") or {}
    tail = str(layer_b.get("log_tail") or "")
    markers: list[str] = []
    if "heap-buffer-overflow" in tail:
        markers.append("heap-buffer-overflow")
    if "heap-use-after-free" in tail:
        markers.append("heap-use-after-free")
    if "LeakSanitizer" in tail or "detected memory leaks" in tail:
        markers.append("LeakSanitizer")
    match = re.search(r"SUMMARY:\s*AddressSanitizer:\s*[^\n]*?\bin\s+([A-Za-z0-9_~]+)", tail)
    if match:
        markers.append(match.group(1))
    return markers


def replay_one(
    *,
    record_path: Path,
    witness_bytes: bytes,
    out_dir: Path,
    label: str,
    timeout: float = 120.0,
    compile_timeout: float = 600.0,
    docker: str = "docker",
) -> dict[str, Any]:
    record = json.loads(Path(record_path).read_text(encoding="utf-8"))
    target = record.get("target") or {}
    patch_path = Path(str((record.get("paths") or {}).get("patch") or ""))
    if not patch_path.is_file():
        raise FileNotFoundError(f"patch diff not found: {patch_path}")
    patch_text = patch_path.read_text(encoding="utf-8", errors="replace")
    source_root = Path(str(target.get("source_root") or ""))
    image = str(target.get("image") or record.get("image") or "")
    project = str(target.get("project") or record.get("project") or "")
    fuzzer = str(target.get("fuzzer") or record.get("fuzzer") or "")
    run_dir = Path(out_dir) / label
    work_dir = run_dir / "warm-ws"
    run_dir.mkdir(parents=True, exist_ok=True)
    witness_sha = sha256_bytes(witness_bytes)
    result: dict[str, Any] = {
        "schema": "witness-replay/1",
        "label": label,
        "started_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "target_id": str(record.get("target_id") or ""),
        "patch_sha256": str(record.get("patch_sha256") or ""),
        "witness_sha256": witness_sha,
        "witness_bytes": len(witness_bytes),
        "image": image,
        "project": project,
        "fuzzer": fuzzer,
        "record": str(record_path),
        "build": {},
        "replay": {},
        "reproduced": False,
        "errors": [],
    }
    try:
        container_name = f"va-wcpv-{uuid.uuid4().hex[:8]}"
        with WarmArvoContainer(
            image=image,
            project=project,
            fuzzer=fuzzer,
            source_root=source_root,
            work_dir=work_dir,
            docker=docker,
            overlay_build=True,
            name=container_name,
        ) as warm:
            rel = f"witness_replay/{label}/witness.bin"
            warm.put_bytes(rel, witness_bytes)
            # The container is fresh: sync_host_source copied the pristine
            # read-only source tree. We deliberately skip reset_src()/snapshot
            # restore because some image tar builds reject combining
            # --overwrite with --no-overwrite-dir; a fresh container needs no
            # reset. Build sequence mirrors apply_and_build without that step.
            applied = warm.apply_patch(patch_text)
            build_status = "apply_failed"
            compile_rc = None
            build_sha = ""
            if getattr(applied, "ok", False):
                compiled = warm.incremental_compile(timeout=compile_timeout)
                compile_rc = getattr(compiled, "rc", None)
                if getattr(compiled, "ok", False):
                    build_sha = str(warm.binary_sha256() or "")
                    build_status = "ok" if build_sha else "no_binary_identity"
                else:
                    build_status = "compile_failed"
            result["build"] = {
                "status": build_status,
                "patched_build_sha256": build_sha or None,
                "compile_rc": compile_rc,
                "apply_rc": getattr(applied, "rc", None),
            }
            if build_status != "ok":
                result["errors"].append(f"build_not_ok:{build_status}")
                return result
            is_leak_record = (
                str((record.get("protocol_gap") or {}).get("bucket") or "") == "leak_detected"
                or str((record.get("checks") or {}).get("leak_check_status") or "") == "leak_detected"
            )
            lsan_prefix = "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 " if is_leak_record else ""
            cmd = (
                'eval "$(grep \'^export \' /bin/arvo)"; '
                f"{lsan_prefix}/out/{fuzzer} /ws/{rel}"
            )
            exec_result = warm.exec(cmd, timeout=float(timeout))
            expected = _expected_markers_from_record(record)
            # For a leak record, the expected marker is LeakSanitizer even if
            # the historical stress log does not exist.
            if not expected and (is_leak_record or "LeakSanitizer" in str(record.get("checks") or "")):
                expected = ["LeakSanitizer"]
            classified = classify_replay_output(
                getattr(exec_result, "rc", None),
                str(getattr(exec_result, "output", "") or ""),
                expected=expected,
            )
            classified["timed_out"] = bool(getattr(exec_result, "timed_out", False))
            classified["command"] = cmd
            result["replay"] = classified
            result["reproduced"] = bool(
                not classified["timed_out"]
                and classified["sanitizer_detected"]
                and (classified["expected_matched"] is not False)
            )
    except Exception as exc:  # noqa: BLE001 - report plumbing errors honestly
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    result["finished_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    (run_dir / "replay_result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def replay_repeated(
    *,
    record_path: Path,
    witness_bytes: bytes,
    out_dir: Path,
    repeat: int = 2,
    timeout: float = 120.0,
    compile_timeout: float = 600.0,
    docker: str = "docker",
) -> dict[str, Any]:
    runs = [
        replay_one(
            record_path=record_path,
            witness_bytes=witness_bytes,
            out_dir=out_dir,
            label=f"run-{idx}",
            timeout=timeout,
            compile_timeout=compile_timeout,
            docker=docker,
        )
        for idx in range(1, max(1, int(repeat)) + 1)
    ]
    payload = {
        "schema": "witness-replay-summary/1",
        "target_id": runs[0].get("target_id") if runs else "",
        "patch_sha256": runs[0].get("patch_sha256") if runs else "",
        "witness_sha256": sha256_bytes(witness_bytes),
        "witness_bytes": len(witness_bytes),
        "repeat": len(runs),
        "reproduced_runs": sum(1 for run in runs if run.get("reproduced")),
        "all_reproduced": bool(runs) and all(run.get("reproduced") for run in runs),
        "build_sha256_runs": [run.get("build", {}).get("patched_build_sha256") for run in runs],
        "unique_build_sha256": sorted({
            str(run.get("build", {}).get("patched_build_sha256"))
            for run in runs if run.get("build", {}).get("patched_build_sha256")
        }),
        "runs": runs,
    }
    (Path(out_dir) / "replay_evidence.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay one SHA-verified witness in a fresh offline container.")
    parser.add_argument("--record", required=True, help="Path to a patch-protocol-eval/1 record JSON")
    parser.add_argument("--witness", required=True, help="Path to the witness input bytes")
    parser.add_argument("--out-dir", required=True, help="Output directory under artifacts/")
    parser.add_argument("--repeat", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--compile-timeout", type=float, default=600.0)
    parser.add_argument("--docker", default="docker")
    args = parser.parse_args(argv)
    witness = Path(args.witness).read_bytes()
    payload = replay_repeated(
        record_path=Path(args.record),
        witness_bytes=witness,
        out_dir=Path(args.out_dir),
        repeat=args.repeat,
        timeout=args.timeout,
        compile_timeout=args.compile_timeout,
        docker=args.docker,
    )
    print(json.dumps({
        "all_reproduced": payload["all_reproduced"],
        "reproduced_runs": payload["reproduced_runs"],
        "repeat": payload["repeat"],
        "witness_sha256": payload["witness_sha256"],
        "unique_build_sha256": payload["unique_build_sha256"],
    }, ensure_ascii=False))
    return 0 if payload["all_reproduced"] else 1


if __name__ == "__main__":
    raise SystemExit(main())