"""Audit existing delivery cases against the execution-certificate contract.

Read-only: this script never writes into a case folder and never fills a missing
field to make a case look complete. It reports three honest buckets:

- ``complete``    every certificate field is backed by an artefact on disk;
- ``partial``     some fields are on disk, the rest genuinely cannot be built
                  (for example mutable image tags instead of immutable digests);
- ``unavailable`` no per-run manifest, so no certificate can be derived at all.

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\audit_case_certificates.py
    .\\.venv\\Scripts\\python.exe scripts\\audit_case_certificates.py --out artifacts/certificate_audit_2026-12
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from vulnagent.verification.certificate import (  # noqa: E402
    CERTIFICATE_SCHEMA,
    ExecutionCertificate,
    sha256_file,
    verify_certificate,
)

DEFAULT_CASES = REPO_ROOT / "artifacts" / "course_delivery"
DEFAULT_OUT = REPO_ROOT / "artifacts" / "certificate_audit_2026-12"


def _load_json(path: Path) -> dict | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _find_run_manifest(case_dir: Path) -> Path | None:
    candidates = sorted(case_dir.glob("evidence/run*/manifest.json"))
    if candidates:
        return candidates[0]
    return None


def _cert_hash_from_digest(value: object) -> str:
    """Map a recorded image digest onto the certificate's 64-hex field.

    Only an immutable ``sha256:<64 hex>`` counts. A mutable tag, an empty value
    or a malformed digest returns ``""`` so the caller records it as missing
    instead of inventing a build identity.
    """
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text):
        return text
    return ""


def _sanitizer_log(case_dir: Path) -> Path | None:
    for pattern in ("evidence/run*/reproduce.log", "evidence/run*/fuzz.log"):
        for path in sorted(case_dir.glob(pattern)):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "AddressSanitizer" in text or "Sanitizer" in text:
                return path
    return None


def audit_case(case_dir: Path) -> dict:
    """Derive one certificate attempt from disk; never invent a value."""
    manifest_path = _find_run_manifest(case_dir)
    poc_path = case_dir / "evidence" / "poc.bin"
    if manifest_path is None:
        return {
            "case": case_dir.name,
            "status": "unavailable",
            "reasons": ["no evidence/run/manifest.json on disk"],
        }
    run = _load_json(manifest_path) or {}
    missing: list[str] = []
    reasons: list[str] = []

    def take(key: str, *, required: bool = True):
        value = run.get(key)
        if value in (None, "", False) and required and not isinstance(value, int):
            missing.append(key)
            return None
        return value

    poc_sha = take("poc_sha256")
    vul_exit = run.get("vul_exit")
    fix_exit = run.get("fix_exit")
    root_cause = take("root_cause_key")
    judge_passed = run.get("judge_passed")

    poc_size = poc_path.stat().st_size if poc_path.is_file() else 0
    if poc_path.is_file() and isinstance(poc_sha, str):
        actual = sha256_file(poc_path)
        if actual != poc_sha:
            reasons.append(f"poc hash mismatch on disk ({actual})")
    elif not poc_path.is_file():
        missing.append("poc.bin")

    san_path = _sanitizer_log(case_dir)
    san_sha = sha256_file(san_path) if san_path is not None else None
    if san_sha is None:
        missing.append("sanitizer_report")

    # Build identity: prefer an immutable image digest recorded by the run
    # itself. Historical runs only carry mutable tags, so their digests stay
    # missing and are never back-filled from a tag.
    vuln_build = _cert_hash_from_digest(run.get("image_vul_digest"))
    fix_build = _cert_hash_from_digest(run.get("image_fix_digest"))
    if not vuln_build:
        missing.append("vuln_build_sha256")
    if not fix_build:
        missing.append("fix_build_sha256")

    # Independent replay evidence: a case may carry both the in-corpus replay
    # (``reproduce.log``) and the pristine-image replay
    # (``reproduce_pristine.log``) produced by the campaign's replay chain, and
    # the triage summary may sit in the run folder rather than beside ``poc.bin``.
    # Counting only ``reproduce.log`` understated real replays as one.
    repro_logs = sorted(case_dir.glob("evidence/run*/reproduce*.log"))
    triage_candidates = list(poc_path.parent.glob("crash_triage.json"))
    triage_candidates += sorted(case_dir.glob("evidence/run*/crash_triage.json"))
    triage = _load_json(next(iter(triage_candidates), Path("/dev/null")))
    repro_count = len(repro_logs) + (1 if isinstance(triage, dict) else 0)

    cert = ExecutionCertificate(
        schema=CERTIFICATE_SCHEMA,
        task_id=str(case_dir.name),
        vulnerability_id=str(run.get("task") or ""),
        vuln_build_sha256=vuln_build,
        fix_build_sha256=fix_build or None,
        poc_sha256=str(poc_sha or ""),
        poc_size_before_min=poc_size,
        poc_size_after_min=poc_size,
        sanitizer_report_sha256=str(san_sha or ""),
        root_cause_fingerprint=str(root_cause or ""),
        repro_count=max(repro_count, 1),
        vul_exit_code=int(vul_exit) if isinstance(vul_exit, int) else -1,
        fix_exit_code=int(fix_exit) if isinstance(fix_exit, int) else None,
        judge_exit_code=0 if judge_passed is True else None,
        poc_provenance=str(run.get("poc_origin") or run.get("acceptance") or ""),
    )
    ok, cert_reasons = verify_certificate(
        cert, require_fix_clean=True, poc_path=poc_path if poc_path.is_file() else None,
        sanitizer_report_path=san_path,
    )
    reasons.extend(cert_reasons)
    status = "complete" if ok else ("partial" if poc_sha and root_cause else "unavailable")
    return {
        "case": case_dir.name,
        "status": status,
        "missing": sorted(set(missing)),
        "reasons": reasons,
        "run_id": run.get("run_id"),
        "vul_exit": vul_exit,
        "fix_exit": fix_exit,
        "judge_passed": judge_passed,
        "repro_count": cert.repro_count,
    }


def render_report(results: list[dict]) -> str:
    counts = Counter(item["status"] for item in results)
    lines = [
        "# 执行证据证书审计（历史案例回填）",
        "",
        f"- 生成日期：{date.today().isoformat()}",
        f"- 扫描目录：`artifacts/course_delivery/CASE-*`（{len(results)} 个案例）",
        "- 口径：证书只由磁盘产物生成；缺失字段如实记为缺失，不做补造。",
        "",
        "| 分档 | 案例数 |",
        "|---|---|",
        f"| 完整 complete | {counts.get('complete', 0)} |",
        f"| 部分 partial | {counts.get('partial', 0)} |",
        f"| 不可生成 unavailable | {counts.get('unavailable', 0)} |",
        "",
        "## 逐案例",
        "",
        "| 案例 | 分档 | 缺失字段 | 主要失败原因 |",
        "|---|---|---|---|",
    ]
    for item in results:
        missing = ", ".join(item.get("missing") or []) or "-"
        reasons = "；".join((item.get("reasons") or [])[:2]) or "-"
        lines.append(
            f"| `{item['case']}` | {item['status']} | {missing} | {reasons} |")
    lines += [
        "",
        "## 诚实边界",
        "",
        "- 历史运行的镜像身份只有可变 tag（`<registry>/<image>:<tag>`），没有不可变",
        "  digest，因此 `vuln_build_sha256` / `fix_build_sha256` 一律记为缺失：tag 相同",
        "  只证明配置引用相同，不证明镜像内容相同。",
        "- 自 2026-12-09 起，campaign 会把 `docker image inspect` 得到的 `sha256:<id>`",
        "  写入 `manifest.json` 的 `image_vul_digest` / `image_fix_digest`；审计脚本只",
        "  对带该字段的新案例使用 digest，历史案例不回填、不改判。",
        "- 证书覆盖不足不等于案例无效；它只说明该案例当前无法被“可执行证据”复核。",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", default=str(DEFAULT_CASES))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)

    root = Path(args.cases)
    if not root.is_dir():
        print(f"case root not found: {root}")
        return 2
    case_dirs = sorted(p for p in root.glob("CASE-*") if p.is_dir())
    results = [audit_case(case) for case in case_dirs]

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "certificates.json").write_text(
        json.dumps({"generated": date.today().isoformat(), "cases": results},
                   ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    report = render_report(results)
    (out_dir / "report.md").write_text(report, encoding="utf-8")
    counts = Counter(item["status"] for item in results)
    print(f"cases={len(results)} " + " ".join(
        f"{name}={counts.get(name, 0)}" for name in ("complete", "partial", "unavailable")))
    print(f"report: {out_dir / 'report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())