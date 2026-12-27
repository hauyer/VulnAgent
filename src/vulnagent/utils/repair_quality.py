"""Read-only Phase 4 v2 five-dimensional repair quality comparator.

Never produces a verification, mutates VulnerabilityStatus, or applies a patch.
Upgrades v1's flat 75-pt binary saturation + line-count-only proxy to graded,
evidence-backed sub-scores across all five dimensions (sum = 100):
  * ``correctness``     (30) — strict acceptance + root-cause cleanliness + differential stress depth
  * ``behavior``        (30) — semantic receipt + coverage/path preservation fidelity + multi-input breadth
  * ``scope``           (15) — empirically scaled change lines, file/function locality & anti-deletion guard
  * ``stability``       (15) — LSan + cryptographically bound stress variant breadth & Layer-B cleanliness
  * ``maintainability`` (10) — hunk fragmentation, formatting, debug artifacts & structural complexity delta
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import math
import re
from typing import Any

from vulnagent.utils.patch_review import sha256_identity

_SCHEMA = "repair-quality/2"
_CALIBRATION_VERSION = "empirical-fleet12-v2"
_WEIGHTS = (
    ("correctness", 30),
    ("behavior", 30),
    ("scope", 15),
    ("stability", 15),
    ("maintainability", 10),
)
_HUNK = re.compile(r"^@@ -\d+(?:,(\d{1,10}))? \+\d+(?:,(\d{1,10}))? @@(.*)$")
_CROSS_CHECKS = (
    "distinct_outputs_across_inputs",
    "grouped_suite_oracle",
    "relation:outputs_distinct",
    "relation:output_size_monotonic",
)
_DISTINCT_CHECKS = frozenset({
    "distinct_outputs_across_inputs",
    "relation:outputs_distinct",
})
_DEFENSIVE_GUARD_RE = re.compile(
    r"\b(if\s*\(|return\s+(NULL|nullptr|false|False|-1|0|ERR|ERROR|stbi__err|BADINT)|"
    r"goto\s+(fail|err|error|cleanup|out|done)|sizeof\s*\(|NULL|nullptr)\b"
)
_MAGIC_POC_GUARD_RE = re.compile(
    r"\b(?:poc|crash_input|exploit_input)\b|"
    r"\b(?:\w+_)?(?:size|len|length|input_id|sample_id)\s*==\s*"
    r"(?:[1-9]\d{1,}|0x[0-9a-f]{2,})\b",
    re.IGNORECASE,
)
_DEBUG_ARTIFACT_RE = re.compile(
    r"^\s*(?:#\s*if\s+0\b|//\s*TODO\b|//\s*FIXME\b|//\s*HACK\b|"
    r"(?:fprintf\s*\(\s*stderr|printf\s*\(|std::cerr|std::cout|print\s*\())"
)
_COMMENTED_CODE_RE = re.compile(r"^\s*(?://|#|/\*).*;\s*$")
_BRANCH_KEYWORD_RE = re.compile(r"\b(if|else\s+if|for|while|switch|catch|goto)\b")
_NON_CODE = re.compile(r'''//.*|/\*.*?(?:\*/|$)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''', re.X)
_FUNCTION = re.compile(r"(?:\bdef\s+|\bfn\s+)?([a-zA-Z_][\w:]*)\s*\(")


def measure_changes(diff: str) -> dict[str, Any]:
    """Measure the complete applied unified diff, never a display preview.

    Reject incomplete hunks and unsupported non-text changes. Extracts both
    base diff counts (backward-compatible) and objective structural metrics
    (function locality, defensive guards, suspicious deletions, debug/magic
    overfitting signals, and structural branching delta).
    """
    files: set[str] = set()
    funcs: set[str] = set()
    added = removed = hunks = style = old = new = 0
    defensive_guards = suspicious_deletions = magic_literal_guards = 0
    debug_artifacts = added_branches = removed_branches = 0
    added_in_hunk = removed_in_hunk = 0
    hunk_removed_logic = 0
    before = after = ""
    pending_header = False

    def _flush_hunk() -> None:
        nonlocal suspicious_deletions, added_in_hunk, removed_in_hunk, hunk_removed_logic
        # Pure deletion of logic lines without adding any replacement guard
        if hunk_removed_logic > 0 and added_in_hunk == 0:
            suspicious_deletions += hunk_removed_logic
        added_in_hunk = removed_in_hunk = hunk_removed_logic = 0

    for line in diff.split("\n"):
        if line.startswith("\\ No newline at end of file"):
            continue
        if old or new:
            sign = line[:1]
            if sign not in ("+", "-", " "):
                return {}
            old -= int(sign != "+")
            new -= int(sign != "-")
            if min(old, new) < 0:
                return {}
            body = line[1:]
            code = _NON_CODE.sub("", body).strip()
            logic = bool(code.strip("{};")) and not code.startswith(("#", "* "))
            if sign == "-":
                removed += 1
                removed_in_hunk += 1
                if logic:
                    hunk_removed_logic += 1
                    removed_branches += len(_BRANCH_KEYWORD_RE.findall(code))
            elif sign == "+":
                added += 1
                added_in_hunk += int(logic)
                style += int(len(body.expandtabs(4)) > 120 or body.endswith((" ", "\t")))
                if _DEFENSIVE_GUARD_RE.search(code):
                    defensive_guards += 1
                if _MAGIC_POC_GUARD_RE.search(code):
                    magic_literal_guards += 1
                if _DEBUG_ARTIFACT_RE.search(body) or _COMMENTED_CODE_RE.search(body):
                    debug_artifacts += 1
                added_branches += len(_BRANCH_KEYWORD_RE.findall(code))
            if old == 0 and new == 0:
                _flush_hunk()
        elif line.startswith("--- "):
            if pending_header:
                return {}
            pending_header = True
            before, after = line[4:].split("\t")[0], ""
        elif line.startswith("+++ ") and pending_header and before and not after:
            after = line[4:].split("\t")[0]
        elif match := _HUNK.match(line):
            if not before or not after:
                return {}
            pending_header = False
            target_file = before if after == "/dev/null" else after
            files.add(target_file)
            ctx_fn = (match.group(3) or "").strip()
            func = _FUNCTION.search(ctx_fn)
            if func and func.group(1) not in {"if", "for", "switch", "while", "catch"}:
                funcs.add(f"{target_file}:{func.group(1)}")
            hunks += 1
            old, new = (int(v or 1) for v in match.groups()[:2])
            if not (old or new):
                return {}
        elif line and not line.startswith((
            "diff --git ", "index ", "new file mode ", "deleted file mode ",
        )):
            return {}
    if old or new or pending_header or not files or not (added + removed):
        return {}
    return {
        "patch_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(),
        "files": len(files),
        "hunks": hunks,
        "added": added,
        "removed": removed,
        "style_warnings": style,
        "functions_touched": len(funcs),
        "function_context_available": bool(funcs),
        "defensive_guards": defensive_guards,
        "suspicious_deletions": suspicious_deletions,
        "magic_literal_guards": magic_literal_guards,
        "debug_artifacts": debug_artifacts,
        "nesting_delta": max(0, added_branches - removed_branches),
    }


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _valid_changes(metrics: dict[str, Any], patch: str) -> bool:
    req_keys = ("files", "hunks", "added", "removed", "style_warnings")
    opt_keys = (
        "functions_touched",
        "defensive_guards",
        "suspicious_deletions",
        "magic_literal_guards",
        "debug_artifacts",
        "nesting_delta",
    )
    if not (
        patch
        and sha256_identity(metrics.get("patch_sha256")) == patch
        and all(type(metrics.get(k)) is int and 0 <= metrics[k] <= 10**9 for k in req_keys)
        and 0 < metrics["files"] <= metrics["hunks"]
        and metrics["added"] + metrics["removed"] > 0
        and metrics["style_warnings"] <= metrics["added"]
    ):
        return False
    for k in opt_keys:
        if type(metrics.get(k)) is not int or not 0 <= metrics[k] <= 10**9:
            return False
    return (metrics["functions_touched"] <= metrics["hunks"]
            and metrics["suspicious_deletions"] <= metrics["removed"]
            and max(metrics[k] for k in ("magic_literal_guards", "debug_artifacts",
                                          "defensive_guards")) <= metrics["added"])


def _coverage_retention_ratio(row: dict[str, Any]) -> float | None:
    ft_base = row.get("ft_baseline")
    ft_fix = row.get("ft_fixed")
    if (
        type(ft_base) in (int, float) and 0 < ft_base <= 2**63
        and type(ft_fix) in (int, float) and 0 <= ft_fix <= 2**63
    ):
        return min(1.0, float(ft_fix) / float(ft_base))
    return None


def _quality(
    row: dict[str, Any],
    *,
    weights: dict[str, float] | None = None,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    w = dict(_WEIGHTS) if weights is None else dict(weights)
    projection = row["acceptance_projection"]
    current = projection["current_acceptance"]
    facts = projection["unified_acceptance"]
    behavior = _mapping(row.get("behavior_regression"))
    suite = _mapping(behavior.get("suite_semantic_checks"))
    audit = _mapping(row.get("semantic_audit"))
    metrics = _mapping(audit.get("change_metrics"))
    stress = _mapping(row.get("stress"))
    binding = _mapping(stress.get("identity_binding"))
    patch = sha256_identity(row.get("patch_sha256"))
    key = (
        behavior.get("task_id"),
        row.get("candidate_id"),
        sha256_identity(row.get("vuln_build_sha256")),
        sha256_identity(row.get("poc_sha256")),
        sha256_identity(behavior.get("suite_sha256")),
        sha256_identity(binding.get("suite_identity_sha256")),
    )
    reasons: list[str] = []
    if not current["strict_verified"] or current["review_status"] != "verified":
        reasons.append("strict_acceptance_required")
    if (
        not facts["strict_verified_cryptographically_bound"]
        or binding.get("schema") != "stress-identity-binding/1"
        or stress.get("schema") != "patch-stress/3"
        or sha256_identity(binding.get("poc_sha256")) != key[3]
        or sha256_identity(binding.get("patch_sha256")) != patch
        or sha256_identity(binding.get("patched_build_sha256")) != sha256_identity(row.get("patched_build_sha256"))
        or not sha256_identity(binding.get("observation_manifest_sha256"))
        or not all(isinstance(binding.get(k), str) and binding[k].strip()
                   for k in ("producer_id", "verification_run_id"))
        or binding.get("verification_run_id") == behavior.get("run_id")
        or row.get("task_id", key[0]) != key[0]
        or binding.get("task_id") != behavior.get("task_id")
        or binding.get("candidate_id") != row.get("candidate_id")
    ):
        reasons.append("bound_stress_required")
    if projection["missing_originals"]:
        reasons.append("missing_originals")
    if not all(isinstance(k, str) and k.strip() for k in key):
        reasons.append("comparison_identity_missing")
    if (
        behavior.get("schema") != "behavior-receipt/2"
        or behavior.get("candidate_id") != row.get("candidate_id")
        or not isinstance(behavior.get("producer_id"), str)
        or not behavior["producer_id"].strip()
        or not sha256_identity(behavior.get("observation_manifest_sha256"))
    ):
        reasons.append("observation_identity_missing")
    if current["behavior_validation_tier"] != "semantic":
        reasons.append("semantic_suite_required")
    checks = suite.get("checks")
    if not (
        suite.get("evaluated") is True
        and suite.get("status") == "pass"
        and not suite.get("violations")
        and isinstance(checks, list)
        and checks
        and all(_mapping(c).get("status") == "pass" for c in checks)
        and any(c.get("check") in _CROSS_CHECKS for c in checks)
        and isinstance(behavior.get("required_indices"), list)
        and len(behavior["required_indices"]) >= 2
    ):
        reasons.append("multi_input_checks_required")
    measured = _valid_changes(metrics, patch)
    if not measured:
        reasons.append("complete_diff_metrics_required")

    points: dict[str, float | None] = {dim: None for dim, _ in _WEIGHTS}
    subscores: dict[str, dict[str, Any]] = {}

    magic_guards = int(metrics.get("magic_literal_guards", 0)) if measured else 0
    suspicious_del = int(metrics.get("suspicious_deletions", 0)) if measured else 0
    debug_art = int(metrics.get("debug_artifacts", 0)) if measured else 0
    funcs_touched = int(metrics.get("functions_touched", 0)) if measured else 0
    nesting_delta = int(metrics.get("nesting_delta", 0)) if measured else 0

    # 1. Correctness (default weight 30): base strict (80%) + clean locality (10%) + stress depth (10%)
    if current["strict_verified"] and facts["semantic_audit_passed"]:
        base_frac = 0.80
        locality_frac = 0.10 if (not audit.get("flags") and magic_guards == 0) else 0.0
        st_status = str(stress.get("status") or "")
        st_schema = str(stress.get("schema") or "")
        if st_status == "clean" and st_schema == "patch-stress/3":
            depth_frac = 0.10
        elif st_status == "clean":
            depth_frac = 0.08
        else:
            depth_frac = 0.05
        points["correctness"] = round(w["correctness"] * (base_frac + locality_frac + depth_frac), 3)
        subscores["correctness"] = {
            "strict_base": round(w["correctness"] * base_frac, 3),
            "root_cause_clean": round(w["correctness"] * locality_frac, 3),
            "differential_depth": round(w["correctness"] * depth_frac, 3),
        }

    # 2. Functional Behavior Preservation (default weight 30):
    #    base semantic multi-input (66.7%) + coverage/path fidelity (16.7%) + breadth/distinctness (16.7%)
    if (
        not any(
            k in reasons
            for k in (
                "semantic_suite_required",
                "multi_input_checks_required",
                "observation_identity_missing",
            )
        )
        and facts["functional_validation"]
    ):
        evidence_kind = suite.get("evidence_kind")
        # A path profile alone cannot demonstrate output equivalence.
        base_b = (20.0 if evidence_kind == "sample_oracle" else 16.0) / 30.0
        cov_ratio = _coverage_retention_ratio(row)
        if cov_ratio is None:
            cov_fidelity = 0.0
        else:
            # 0.98+ -> 1.0; linearly scales down to 0.0 at 0.85
            cov_fidelity = max(0.0, min(1.0, (cov_ratio - 0.85) / 0.13))
        req_n = len(behavior.get("required_indices") or ())
        breadth_frac = min(1.0, req_n / 3.0)
        has_distinct = any(
            _mapping(c).get("check") in _DISTINCT_CHECKS and _mapping(c).get("status") == "pass"
            for c in (checks or ())
        )
        distinct_frac = 1.0 if has_distinct else 0.5
        total_b_frac = base_b + (5.0 / 30.0) * cov_fidelity + (3.0 / 30.0) * breadth_frac + (2.0 / 30.0) * distinct_frac
        points["behavior"] = round(w["behavior"] * min(1.0, total_b_frac), 3)
        subscores["behavior"] = {
            "evidence_kind": evidence_kind or "unspecified",
            "semantic_base": round(w["behavior"] * base_b, 3),
            "coverage_fidelity": None if cov_ratio is None else round(w["behavior"] * (5.0 / 30.0) * cov_fidelity, 3),
            "suite_breadth_and_distinctness": round(
                w["behavior"] * ((3.0 / 30.0) * breadth_frac + (2.0 / 30.0) * distinct_frac), 3
            ),
            "ft_retention_ratio": None if cov_ratio is None else round(cov_ratio, 4),
        }

    # 3. Stability & Anti-Bypass (default weight 15):
    #    base LSan+bound stress (66.7%) + variant breadth (20%) + Layer-B fuzz/differential depth (13.3%)
    if facts["leak_clean"] and facts["stress_clean"] and facts["strict_verified_cryptographically_bound"]:
        v_tot = stress.get("variants_total")
        v_cnt = int(v_tot) if type(v_tot) is int and v_tot >= 0 else 0
        variant_frac = min(24, v_cnt) / 24.0
        layer_b = _mapping(stress.get("layer_b"))
        lb_status = str(layer_b.get("status") or "").strip().lower()
        if str(stress.get("status") or "") == "clean_with_preexisting_note":
            lb_frac = 0.50
        elif lb_status == "skipped_non_libfuzzer_driver":
            lb_frac = 0.75 if v_cnt >= 24 else 0.50
        elif layer_b.get("crashed") is False:
            lb_frac = 1.0
        else:
            lb_frac = 0.50
        total_s_frac = (10.0 / 15.0) + (3.0 / 15.0) * variant_frac + (2.0 / 15.0) * lb_frac
        points["stability"] = round(w["stability"] * min(1.0, total_s_frac), 3)
        subscores["stability"] = {
            "bound_lsan_stress_base": round(w["stability"] * (10.0 / 15.0), 3),
            "variant_breadth": round(w["stability"] * (3.0 / 15.0) * variant_frac, 3),
            "layer_b_depth": round(w["stability"] * (2.0 / 15.0) * lb_frac, 3),
        }

    # 4 & 5. Scope (15) and Maintainability (10): empirically scaled structural metrics
    if measured:
        lines = metrics["added"] + metrics["removed"]
        extra_funcs = max(0, funcs_touched - 1)
        scope_penalty = (
            max(0, lines - 1) / 30.0
            + (metrics["files"] - 1) / 2.0
            + extra_funcs / 4.0
            + suspicious_del * 0.25
            + magic_guards * 0.50
        )
        points["scope"] = round(w["scope"] / (1.0 + scope_penalty), 3)
        subscores["scope"] = {
            "changed_lines": lines,
            "files": metrics["files"],
            "functions_touched": funcs_touched or None,
            "suspicious_deletions": suspicious_del,
            "magic_literal_guards": magic_guards,
        }

        extra_hunks = max(0, metrics["hunks"] - metrics["files"])
        maint_penalty = (
            extra_hunks / 4.0
            + metrics["style_warnings"] / 3.0
            + debug_art * 0.50
            + max(0, nesting_delta - 1) / 6.0
            + suspicious_del * 0.20
        )
        points["maintainability"] = round(w["maintainability"] / (1.0 + maint_penalty), 3)
        subscores["maintainability"] = {
            "hunks": metrics["hunks"],
            "style_warnings": metrics["style_warnings"],
            "debug_artifacts": debug_art,
            "nesting_delta": nesting_delta,
        }

    eligible = not reasons and all(v is not None for v in points.values())
    return {
        "schema": _SCHEMA,
        "calibration_version": _CALIBRATION_VERSION,
        "status": "eligible" if eligible else "not_ranked",
        "reasons": reasons,
        "points": points,
        "subscores": subscores,
        "weights": dict(w),
        "score": round(sum(points.values()), 3) if eligible else None,
        "rank": None,
        "comparable_count": 0,
        "verdict_effect": "none",
    }, key


def attach_repair_quality(
    rows: list[dict[str, Any]],
    *,
    weights: dict[str, float] | None = None,
) -> None:
    """Attach advisory scores and tie-preserving ranks to fresh report rows only."""
    if weights is not None and (
        set(weights) != set(dict(_WEIGHTS))
        or any(type(v) not in (int, float) or not 0 <= v <= 100 for v in weights.values())
        or not math.isclose(sum(weights.values()), 100.0, abs_tol=1e-6)
    ):
        raise ValueError("five finite nonnegative weights must sum to 100")
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        quality, group = _quality(row, weights=weights)
        row["repair_quality"] = quality
        if quality["status"] == "eligible":
            groups[group].append(quality)
    for group in groups.values():
        ordered = sorted(group, key=lambda item: item["score"], reverse=True)
        last = None
        rank = 0
        for index, item in enumerate(ordered, 1):
            if last != item["score"]:
                rank, last = index, item["score"]
            item["comparable_count"] = len(group)
            item["rank"] = rank if len(group) > 1 else None

    for row in rows:
        quality = row["repair_quality"]
        quality["summary_zh"] = _summary(quality)


def _summary(quality: dict[str, Any]) -> str:
    labels = (
        ("correctness", "正确性"),
        ("behavior", "功能保持"),
        ("scope", "修改范围"),
        ("stability", "稳定性"),
        ("maintainability", "可维护性"),
    )
    reasons = {
        "strict_acceptance_required": "未通过严格验收",
        "bound_stress_required": "压力记录未完整绑定",
        "missing_originals": "原件不齐",
        "comparison_identity_missing": "缺少对照身份",
        "observation_identity_missing": "行为收据身份或观测清单不完整",
        "semantic_suite_required": "缺少语义回归",
        "multi_input_checks_required": "跨样本验证不完整",
        "complete_diff_metrics_required": "缺少与补丁匹配的完整差异统计",
    }
    if quality["score"] is None:
        return "未评分（" + "，".join(reasons[k] for k in quality["reasons"]) + "）"
    text = " · ".join(f"{label} {quality['points'][k]}" for k, label in labels)
    text += f" · 总分 {quality['score']}/100"
    behavior = quality["subscores"]["behavior"]
    if behavior["evidence_kind"] == "execution_profile":
        text += " · 仅验证执行路径保持"
    if behavior["coverage_fidelity"] is None:
        text += " · FT 未测，覆盖项未加分"
    if quality["rank"]:
        text += f" · 同组排名 {quality['rank']}/{quality['comparable_count']}"
    return text
