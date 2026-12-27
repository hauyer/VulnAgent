"""Post-hoc verification of a CVE-reproduction run (plan section 8.4.7).

HOLDS THE ANSWERS. This script is the ONLY place where known-vulnerability
details live (CVE ids, function names, trigger shape). It consumes the
run-side manifest and crash artifacts and decides whether the discovery
run independently re-triggered the known historical bug.

Output grades:
  verified    -> crash lands in the expected parser path, reproducible,
                 fixed build is clean
  partial     -> crash reproduced but stack does not match the expected
                 location / fixed build still crashes
  miss        -> no crash artifacts at all
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Known-answer registry (deliberately local to this verification script).
KNOWN_ANSWERS = {
    "tinyxml2-character-ref": {
        "cve_ids": ["CVE-2024-50615", "CVE-2024-50614"],
        "expected_function": "XMLUtil::GetCharacterRef",
        "fault_class": "assertion",  # reachable TIXMLASSERT -> SIGABRT
        "trigger_shape": "entity character reference with an overflowing digit run",
        "note": "public historical bug, practice target only, NOT a 0day claim",
    },
}


def read_manifest(work_dir: Path) -> dict:
    path = work_dir / "manifest.json"
    if not path.is_file():
        raise FileNotFoundError(f"manifest missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def classify_grade(manifest: dict, answer: dict) -> tuple[str, list[str]]:
    """Grade a CVE-repro run with strict evidence (WP0, dev doc 9.4).

    ``verified`` now requires BOTH a reproducible crash whose stack lands on
    the expected target function AND a clean fixed-build comparison. A mere
    crash-class match without the expected location downgrades to
    ``partial``; classification output is not an independent proof.
    """
    reasons: list[str] = []
    crashes = manifest.get("crashes", [])
    if not crashes:
        return "miss", ["no crash artifacts collected"]

    location_matched = False
    class_matched = False
    for crash in crashes:
        head = "\n".join(crash.get("stack_head", []))
        if answer["expected_function"] in head:
            location_matched = True
            reasons.append("stack lands on expected target function")
        if crash.get("classified") == answer["fault_class"]:
            class_matched = True
            reasons.append("crash class matches expected fault family")

    fixed = manifest.get("fixed_compare", {})
    clean = bool(fixed.get("clean"))
    if not clean:
        reasons.append("fixed build still crashes on replay (compare failed)")

    if location_matched and clean:
        return "verified", reasons
    if location_matched and not clean:
        return "partial", reasons + ["expected location matched but fixed build not clean"]
    if class_matched and clean:
        return "partial", reasons + [
            f"crash class matches but stack does NOT land on "
            f"{answer['expected_function']}; location not confirmed"
        ]
    return "partial", reasons + [
        f"no stack match for {answer['expected_function']} (class-only or "
        "unlocated crash cannot prove this root cause)"
    ]


def verify(work_dir: Path) -> int:
    manifest = read_manifest(work_dir)
    target = manifest.get("target", "")
    answer = KNOWN_ANSWERS.get(target)
    if answer is None:
        print(json.dumps({
            "target": target,
            "grade": "no_known_answer",
            "note": "target not in verification registry",
        }, ensure_ascii=False, indent=2))
        return 2

    grade, reasons = classify_grade(manifest, answer)
    report = {
        "target": target,
        "cve_ids": answer["cve_ids"],
        "grade": grade,
        "reasons": reasons,
        "fuzz": manifest.get("fuzz", {}),
        "crash_count": len(manifest.get("crashes", [])),
        "fixed_clean": manifest.get("fixed_compare", {}).get("clean"),
        "honest_note": answer["note"],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if grade == "verified" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", default="artifacts/cve_repro/work")
    args = parser.parse_args(argv)
    return verify(REPO_ROOT / args.workdir)


if __name__ == "__main__":
    sys.exit(main())
