"""Stage 6 driver: real Discover → Patch → Differential regress loop.

For one real ``n132/arvo`` target this script

1. reads the crash report and the crash frame's source context from the
   vulnerable image (read-only ``sed`` in a throw-away container),
2. asks a real model for a unified diff (bounded to ``--max-rounds``, each
   round conditioned on the *observed* failure text of the previous one),
3. hands the diff to :class:`ContainerPatchValidator`, which applies it inside
   the image, rebuilds with the image's own ``compile``, replays the exact PoC
   and runs the corpus regression gate,
4. writes ``summary.json`` next to the per-round logs.

Nothing is assumed: a round that fails compile or still crashes the PoC is
recorded as such and the patch never becomes "verified".

Usage (PowerShell):

    $env:PYTHONPATH='src;.'
    .\\.venv\\Scripts\\python.exe experiments\\run_patch_loop.py `
        --task arvo:395207094 --project wavpack `
        --image n132/arvo:395207094-vul --fuzzer fuzz_wavpack `
        --poc artifacts/course_delivery/CASE-17-.../evidence/poc.bin `
        --corpus artifacts/final_seal_2026-12-10/arvo_fix1/arvo-395207094/container_ws/corpus `
        --crash-log artifacts/.../reproduce.log `
        --crash-frame /src/wavpack/src/read_words.c:416 `
        --root-cause "wavpack::heap-use-after-free::get_words_lossless"
"""

from __future__ import annotations

import argparse
import asyncio
import json
import posixpath
import re
import subprocess
import sys
from pathlib import Path

from vulnagent.settings import get_settings
from vulnagent.contracts.patch_verification import PatchVerificationRequest
from vulnagent.verification.patch_port import ContainerPatchVerificationAdapter
from vulnagent.verification.patch_generator import (
    PatchDiffAttempt,
    PatchGenerator,
    build_patch_prompt,
    diff_target_path,
    reanchor_unified_diff,
)


def _posix(value: str) -> str:
    return str(value).replace("\\", "/")


def normalize_frame_path(frame: str) -> str:
    """Collapse ``..`` inside a frame path so it can be opened for real.

    tinygltf is compiled from ``tests/fuzzer/build/../..``, so its ASan frames
    carry that prefix and plain ``awk`` fails on a directory that does not exist
    in the image even though the file does.
    """
    path, _, line = frame.rpartition(":")
    if not path:
        return frame
    return f"{posixpath.normpath(path)}:{line}"


def read_source_context(image: str, frame: str, *, radius: int = 80) -> str:
    """Return ``path:line`` ± radius from the image, crash line marked ``>>``."""
    frame = normalize_frame_path(frame)
    path, _, line_text = frame.rpartition(":")
    line = int(line_text)
    start = max(1, line - radius)
    end = line + radius
    script = (
        f"awk 'NR>={start} && NR<={end} "
        f"{{ if (NR=={line}) printf \">> %5d %s\\n\", NR, $0; "
        "else printf \"   %5d %s\\n\", NR, $0 }' "
        f"{path}"
    )
    proc = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "--network", "none",
         image, "/bin/bash", "-c", script],
        capture_output=True, text=True, errors="replace", timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"source context extraction failed for {frame}: {proc.stderr[:400]}")
    return f"file: {path}\n{proc.stdout}"


def read_symbol_context(image: str, project: str, rel_path: str, symbol: str,
                        *, span: int = 60, line: int = 0) -> str:
    """Return the body region of ``symbol`` from the image (read-only).

    ``line`` pins the excerpt to a known offset instead of the first textual
    match: ``grep ... | head -1`` lands on the forward declaration for most C
    helpers, so the model saw a prototype while the bug sat 400 lines below and
    invented its own context lines. Every line is printed with its number, which
    is what lets a model copy the surrounding text verbatim into a hunk.
    """
    if line > 0:
        start = max(1, line - 3)
        end = line + span
        script = (
            f"cd /src/{project} 2>/dev/null || cd /src; "
            f"awk 'NR>={start} && NR<={end} "
            f"{{ if (NR=={line}) printf \">> %5d %s\\n\", NR, $0; "
            "else printf \"   %5d %s\\n\", NR, $0 }' "
            f"{rel_path}"
        )
    else:
        script = (
            f"cd /src/{project} 2>/dev/null || cd /src; "
            f"n=$(grep -n '{symbol}' {rel_path} | head -1 | cut -d: -f1); "
            f"if [ -n \"$n\" ]; then "
            f"awk -v s=\"$((n-3))\" -v e=\"$((n+{span}))\" -v t=\"$n\" "
            "'NR>=s && NR<=e { if (NR==t) printf \">> %5d %s\\n\", NR, $0; "
            "else printf \"   %5d %s\\n\", NR, $0 }' "
            f"{rel_path}; fi"
        )
    proc = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "--network", "none",
         image, "/bin/bash", "-c", script],
        capture_output=True, text=True, errors="replace", timeout=180,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    return f"file: {rel_path} (around {symbol})\n{proc.stdout}"


_FRAME_SITE_RE = re.compile(r"(/src/[^\s:()]+?\.(?:c|cc|cpp|cxx|h|hpp|go|py|rs|js|ts)):(\d+)")
_RUNTIME_MARKERS = (
    "/usr/", "/lib/", "/lib64/", "/opt/", "/src/llvm-project/",
    "compiler-rt", "libfuzzer", "libfuzzer", "sanitizer_common",
)


def extract_project_frames(crash_log: str, *, max_frames: int = 3) -> list[str]:
    """Return ``path:line`` for the first project frames of the crashing stack.

    A single ``#0`` frame cannot explain a buffer contract: ``jsoncpp``'s
    ``skipSpaces`` reads past ``end_``, and only the caller that *built* that
    pair of pointers shows where the length came from. Runtime frames carry no
    project code, so they are dropped before the limit is applied.
    """
    frames: list[str] = []
    seen_sites: set[str] = set()
    for raw in crash_log.splitlines():
        stripped = raw.strip()
        if not stripped.startswith("#") or " in " not in stripped:
            continue
        lowered = stripped.lower()
        if any(marker in lowered for marker in _RUNTIME_MARKERS):
            continue
        match = _FRAME_SITE_RE.search(stripped)
        if not match:
            continue
        path, line = match.group(1), match.group(2)
        site = normalize_frame_path(f"{path}:{line}")
        if site in seen_sites:
            continue
        seen_sites.add(site)
        frames.append(site)
        if len(frames) >= max_frames:
            break
    return frames


def build_source_context(image: str, crash_frame: str,
                         extra_frames: list[str] | None = None, *,
                         auto_frames: int = 3,
                         crash_log_text: str = "") -> str:
    """Label the crash site and its callers so the model can see both sides."""
    chain: list[str] = [normalize_frame_path(crash_frame)]
    for frame in extra_frames or []:
        frame = normalize_frame_path(frame)
        if frame and frame not in chain:
            chain.append(frame)
    limit = max(auto_frames, len(chain))
    if crash_log_text:
        for frame in extract_project_frames(crash_log_text,
                                            max_frames=auto_frames):
            if frame not in chain:
                chain.append(frame)
            if len(chain) >= limit:
                break
    blocks: list[str] = []
    for index, frame in enumerate(chain):
        label = "crash site" if index == 0 else "caller"
        radius = 80 if index == 0 else 50
        blocks.append(f"=== Frame #{index} ({label}) ===\n"
                      + read_source_context(image, frame, radius=radius))
    return "\n\n".join(blocks)


def tail_text(path: Path, limit: int = 6000) -> str:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return text[-limit:]


def crash_excerpt(path: Path, limit: int = 6000) -> str:
    """Keep the ASan header (frames, freed-by, allocated-by) plus the tail.

    The stack — not the shadow-byte dump — is what a patch needs, and it sits at
    the *start* of the report, so a plain ``text[-limit:]`` throws it away.
    """
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if len(text) <= limit:
        return text
    head = int(limit * 0.78)
    return text[:head] + "\n...\n" + text[-(limit - head):]


def asan_summary(text: str) -> str:
    """Extract the few lines that decide whether a patch worked.

    Reporting only "still crashes" lets a model repeat the same edit; naming the
    use site and the freeing frame lets it see that the free itself is unchanged.
    """
    lines: list[str] = []
    block = "use"
    for raw in text.splitlines():
        stripped = raw.strip()
        if "ERROR: AddressSanitizer" in stripped:
            lines.append(stripped[:200])
            block = "use"
            continue
        if stripped.startswith("freed by thread"):
            lines.append(stripped[:120])
            block = "free"
            continue
        if stripped.startswith("previously allocated by thread"):
            lines.append(stripped[:120])
            block = "alloc"
            continue
        if stripped.startswith("#") and " in " in stripped:
            try:
                depth = int(stripped.split()[0].lstrip("#"))
            except ValueError:
                continue
            if depth <= 2:
                lines.append(f"[{block}] {stripped[:170]}")
    return "\n".join(lines)


def feedback_for(outcome) -> str:
    """Build the next-round feedback from what really happened.

    Takes a ``PatchVerificationOutcome`` from the shared
    ``PatchVerificationPort`` (the same one the production VerificationAgent
    calls), so this experiment cannot drift from the main chain.
    """
    lines: list[str] = []
    reasons = set(getattr(outcome, "reasons", []) or [])
    logs = dict(getattr(outcome, "logs", {}) or {})
    semantic = dict(getattr(outcome, "semantic_audit", {}) or {})
    if any(str(r).startswith("semantic_audit_failed") for r in reasons):
        flags = ",".join(str(f) for f in semantic.get("flags") or [])
        lines.append(
            "your diff was rejected by the deterministic pseudo-fix audit "
            f"({flags}) before any build ran. "
            + str(semantic.get("advice") or "")
        )
        return "\n".join(lines)
    if "leak_detected" in reasons:
        lines.append(
            "the rebuilt binary passes the crash replay but LeakSanitizer reports "
            "leaked memory, so this is a leak, not a fix. Restore the release and "
            "fix the ordering/lifetime instead.")
    if not getattr(outcome, "applied", False):
        for label, key in (("apply", "apply"), ("compile", "compile")):
            path = logs.get(key) or ""
            if path and Path(path).is_file():
                lines.append(f"[{label}]")
                lines.append(tail_text(Path(path), 1500))
        if not lines:
            lines.append("patch did not apply or the rebuild produced the same binary")
    elif "poc_still_triggers" in reasons:
        poc_log = logs.get("poc_after") or ""
        lines.append(
            "the rebuilt binary still crashes on the provided PoC. The frames "
            "below are from the REBUILT binary, so any line you added is in "
            "place and the reported free is still the one that runs:")
        if poc_log and Path(poc_log).is_file():
            text = Path(poc_log).read_text(encoding="utf-8", errors="replace")
            summary = asan_summary(text)
            if summary:
                lines.extend(["[sanitizer]", summary])
            lines.append(crash_excerpt(Path(poc_log), 3000))
    elif "regression_gate_failed" in reasons:
        lines.append(
            "regression gate failed: "
            f"ft_baseline={getattr(outcome, 'ft_baseline', None)} "
            f"ft_fixed={getattr(outcome, 'ft_fixed', None)}; the fix either "
            "dropped coverage or introduced a new crash on the regression corpus."
        )
        regression_log = logs.get("regression") or ""
        if regression_log and Path(regression_log).is_file():
            lines.append(tail_text(Path(regression_log), 1200))
    return "\n".join(lines)


async def main_async(args: argparse.Namespace) -> int:
    settings = get_settings()
    from vulnagent.llm.router import LLMRouter

    router = LLMRouter.from_settings(settings)
    llm = router.get(args.provider)
    if args.model and hasattr(llm, "with_model"):
        llm = llm.with_model(args.model)

    out_root = Path(args.out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    crash_log = crash_excerpt(Path(args.crash_log), 6000)
    source_context = build_source_context(
        args.image,
        args.crash_frame,
        extra_frames=args.extra_frame or [],
        auto_frames=args.auto_frames,
        crash_log_text=crash_log,
    )
    for spec in args.context_symbol or []:
        rel_path, _, rest = spec.partition(":")
        symbol, _, tail = rest.rpartition(":")
        line = int(tail) if tail.isdigit() else 0
        if line:
            symbol = symbol or rel_path
        else:
            symbol = rest
        extra = read_symbol_context(args.image, args.project, rel_path, symbol,
                                    line=line)
        if extra:
            source_context = source_context + "\n\n" + extra

    generator = PatchGenerator(mock=False)
    warm = None
    stress_tester = None
    if args.generator == "investigator":
        # Read-only export of the vulnerable source; the investigator never
        # writes into the image and the container validator still owns the
        # authoritative build.
        source_root = export_source_tree(args.image, args.project, out_root)
        from vulnagent.research.code_browser import WorkspaceCodeBrowser
        from vulnagent.verification.patch_investigator import (
            InvestigatorPatchGenerator,
        )

        if args.runtime_probe or args.stress_gate:
            # The same warm container serves both the investigator's runtime
            # probe and the stress gate: it mounts the exported tree, so edits
            # the investigator writes on disk are what gets rebuilt and fuzzed.
            from vulnagent.sandbox.warm_arvo_container import WarmArvoContainer

            warm = WarmArvoContainer(
                image=args.image,
                project=args.project,
                fuzzer=args.fuzzer,
                source_root=source_root,
                work_dir=out_root / "warm-ws",
                corpus_dir=args.corpus,
                startup_timeout=300.0,
            ).start()
        if args.stress_gate:
            from vulnagent.verification.patch_stress_tester import (
                PatchStressTester,
            )

            stress_tester = PatchStressTester(
                warm,
                poc_path=args.poc,
                work_dir=out_root / "stress-work",
                fuzz_seconds=args.stress_fuzz_seconds,
                max_variants=args.stress_variants,
                run_timeout=args.stress_timeout,
            )

        generator = InvestigatorPatchGenerator(
            source_root,
            out_root / "investigator-work",
            browser=WorkspaceCodeBrowser(source_root),
            runtime=warm if args.runtime_probe else None,
            runtime_poc=args.poc if args.runtime_probe else "",
        )
    # Single implementation shared with the production graph: the experiment
    # only drives the multi-round prompting policy, the container work happens
    # behind the public ``PatchVerificationPort``.
    patch_port = ContainerPatchVerificationAdapter(patch_generator=generator)
    rounds: list[dict[str, object]] = []
    previous: PatchDiffAttempt | None = None
    final = None
    previous_build_sha = ""

    for round_index in range(1, args.max_rounds + 1):
        # The prompt is part of the audit trail: a round can only be explained
        # if the exact evidence the model saw is kept next to its diff.
        round_dir = out_root / f"round-{round_index}"
        round_dir.mkdir(parents=True, exist_ok=True)
        prompt = build_patch_prompt(
            project=args.project,
            root_cause=args.root_cause,
            crash_log=crash_log,
            source_context=source_context,
            previous_attempt=previous,
        )
        (round_dir / "prompt.txt").write_text(
            prompt, encoding="utf-8", newline="\n")
        suggestion = await generator.generate_llm_diff(
            llm=llm,
            project=args.project,
            root_cause=args.root_cause,
            crash_log=crash_log,
            source_context=source_context,
            previous_attempt=previous,
            round_index=round_index,
        )
        if not suggestion.diff_text:
            rounds.append({"round": round_index, "status": "no_diff",
                           "note": suggestion.note})
            print(f"[round {round_index}] model returned no unified diff")
            previous = PatchDiffAttempt(
                round_index=round_index,
                diff_text="",
                feedback=(suggestion.note or "") +
                         "\nYour answer had no parsable unified diff. Reply with "
                         "the diff only.",
            )
            continue
        print(f"[round {round_index}] running container validation ...")
        raw_diff = suggestion.diff_text
        (round_dir / "patch.raw.diff").write_text(raw_diff, encoding="utf-8")
        anchored = anchor_diff(raw_diff, args.image, args.project)
        if anchored != raw_diff:
            (round_dir / "patch.reanchored.diff").write_text(
                anchored, encoding="utf-8")
        outcome = await patch_port.verify_and_patch(
            PatchVerificationRequest(
                candidate_id=args.task,
                project=args.project,
                image=args.image,
                fuzzer=args.fuzzer,
                poc_path=str(args.poc),
                corpus_dir=str(args.corpus),
                crash_log=crash_log,
                crash_frame=args.crash_frame,
                root_cause=args.root_cause,
                patch_text=anchored,
                out_dir=str(round_dir),
                max_rounds=1,
                source_context=source_context,
            ),
        )
        record = {
            "round": round_index,
            "applies_cleanly": outcome.applied,
            "patched_build_sha256": outcome.patched_build_sha256,
            "vuln_build_sha256": outcome.vuln_build_sha256,
            "poc_exit_code_after": outcome.poc_exit_code_after,
            "ft_baseline": outcome.ft_baseline,
            "ft_fixed": outcome.ft_fixed,
            "fix_validated": outcome.fix_validated,
            "verified": outcome.verified,
            "leak_check_status": outcome.leak_check_status,
            "semantic_audit": dict(outcome.semantic_audit),
            "reasons": list(outcome.reasons),
            "notes": outcome.notes,
        }
        rounds.append(record)
        print(json.dumps(record, ensure_ascii=False))
        final = (round_index, outcome)
        stress_record: dict[str, object] | None = None
        if stress_tester is not None and outcome.verified:
            # Attack the patch the investigator actually left on disk. The tree
            # is caller-owned here, so the gate never resets it.
            stress = stress_tester.run(anchored, apply_patch=False)
            stress_record = stress.as_dict()
            (round_dir / "stress.json").write_text(
                json.dumps(stress_record, ensure_ascii=False, indent=2),
                encoding="utf-8")
            record["stress"] = stress_record
            print(json.dumps({"stress_status": stress_record.get("status")},
                             ensure_ascii=False))
        stress_clean = (stress_record is None
                        or stress_record.get("status") == "clean")
        if outcome.verified and stress_clean:
            break
        feedback = feedback_for(outcome)
        if stress_record is not None and not stress_clean:
            feedback = (
                "STRESS GATE: the container build and the original PoC pass, but "
                "the patch is a bandaid: boundary variants derived from the real "
                "PoC still crash the patched build "
                f"(status={stress_record.get('status')}, "
                f"crashed={stress_record.get('variants_crashed')}/"
                f"{stress_record.get('variants_total')}, "
                "layer_b=" + json.dumps(
                    stress_record.get("layer_b") or {}, ensure_ascii=False) + ").\n"
                "Do not only guard the observed comparison; close the whole "
                "length/overflow precondition that lets this class of input reach "
                "the unsafe operation.\n") + feedback
        if outcome.patched_build_sha256 and (
                outcome.patched_build_sha256 == previous_build_sha):
            feedback = (
                "the rebuild is byte-identical to your previous attempt "
                f"(build sha {outcome.patched_build_sha256[:12]}), so this edit "
                "has no observable effect. Change the statement that performs "
                "the unsafe operation itself.\n" + feedback)
        if outcome.patched_build_sha256:
            previous_build_sha = outcome.patched_build_sha256
        previous = PatchDiffAttempt(
            round_index=round_index,
            diff_text=suggestion.diff_text,
            feedback=feedback,
            applies_cleanly=outcome.applied,
            compile_ok=outcome.applied,
            crash_cleared="poc_still_triggers" not in set(outcome.reasons),
        )

    last_stress = next(
        (item.get("stress") for item in reversed(rounds) if item.get("stress")),
        None,
    )
    strict_verified = bool(
        final
        and final[1].verified
        and (not last_stress or last_stress.get("status") == "clean")
    )
    summary = {
        "task": args.task,
        "project": args.project,
        "image": args.image,
        "fuzzer": args.fuzzer,
        "poc": str(Path(args.poc).resolve()),
        "corpus": str(Path(args.corpus).resolve()),
        "crash_frame": args.crash_frame,
        "root_cause": args.root_cause,
        "model": getattr(llm, "model", ""),
        "generator": args.generator,
        "runtime_probe": bool(args.runtime_probe),
        "stress_gate": bool(args.stress_gate),
        "stress_status": (last_stress or {}).get("status", ""),
        "rounds": rounds,
        "verified": bool(final and final[1].verified),
        "strict_verified": strict_verified,
        "final_certificate": (
            final[1].certificate_path if final else ""
        ),
    }
    (out_root / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"verified": summary["verified"],
                      "strict_verified": strict_verified,
                      "rounds": len(rounds)}, ensure_ascii=False))
    return 0 if strict_verified else 2


def read_file_from_image(image: str, project: str, rel_path: str) -> str:
    """Return one repository file from the image (read-only, no network)."""
    script = (
        f"cd /src/{project} 2>/dev/null || cd /src; "
        f"if [ -f {rel_path} ]; then cat {rel_path}; fi"
    )
    proc = subprocess.run(
        ["docker", "run", "--pull=never", "--rm", "--network", "none",
         image, "/bin/bash", "-c", script],
        capture_output=True, text=True, errors="replace", timeout=180,
    )
    return proc.stdout if proc.returncode == 0 else ""


def export_source_tree(image: str, project: str, out_root: Path) -> Path:
    """Copy ``/src/<project>`` out of the vulnerable image once, read-only."""
    target = out_root / "source" / project
    if (target / ".git").exists() or (target / project).exists() or any(target.glob("*")):
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    created = subprocess.run(
        ["docker", "create", "--pull=never", image],
        capture_output=True, text=True, timeout=120,
    )
    if created.returncode != 0:
        raise RuntimeError(f"docker create failed: {created.stderr[:300]}")
    container = created.stdout.strip()
    try:
        proc = subprocess.run(
            ["docker", "cp", f"{container}:/src/{project}", str(target)],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"docker cp failed: {proc.stderr[:300]}")
    finally:
        subprocess.run(["docker", "rm", container], capture_output=True, timeout=60)
    return target


def anchor_diff(diff: str, image: str, project: str) -> str:
    """Recompute hunk positions from the real files before the container runs."""
    paths: list[str] = []
    for line in diff.splitlines():
        if line.startswith("+++ "):
            rel = diff_target_path(line)
            if rel and rel not in paths:
                paths.append(rel)
    sources = {path: read_file_from_image(image, project, path) for path in paths}
    return reanchor_unified_diff(diff, sources)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--fuzzer", required=True)
    parser.add_argument("--poc", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--crash-log", required=True)
    parser.add_argument("--crash-frame", required=True,
                        help="container path:line of the top project frame")
    parser.add_argument("--root-cause", required=True)
    parser.add_argument("--extra-frame", action="append", default=[],
                        help="extra caller context: 'container/path.c:123'")
    parser.add_argument("--auto-frames", type=int, default=3,
                        help="how many project frames of the ASan stack to embed")
    parser.add_argument("--context-symbol", action="append", default=[],
                        help="extra context: 'src/file.c:function_name' or "
                             "'src/file.c:anything:LINE' to pin the excerpt")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--generator", choices=("legacy", "investigator"),
                        default="legacy",
                        help="legacy = one-shot diff prompt; investigator = bounded read-only tool loop")
    parser.add_argument("--provider", default="deepseek")
    parser.add_argument("--model", default="")
    parser.add_argument(
        "--runtime-probe", action="store_true",
        help="give the investigator a warm container to read real runtime values",
    )
    parser.add_argument(
        "--stress-gate", action="store_true",
        help="attack each verified patch with boundary variants before accepting it",
    )
    parser.add_argument("--stress-fuzz-seconds", type=int, default=30)
    parser.add_argument("--stress-variants", type=int, default=24)
    parser.add_argument("--stress-timeout", type=int, default=300)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return asyncio.run(main_async(args))


if __name__ == "__main__":
    sys.exit(main())