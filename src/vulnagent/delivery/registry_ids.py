"""Registry loading, stable case IDs, ledger lookup, and integrity checks."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable

from vulnagent.delivery.constants import (
    BuiltCase,
    COMMIT_RE,
    CWE_RE,
    FORBIDDEN_SOURCE_LITERALS,
    STABLE_ID_SCHEMA,
    STABLE_IDS_PATH,
    _repo_rel,
    get_repo_root,
)


def load_registry(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("registry schema_version must be 1")
    return data


def stable_ids_path(reg: dict) -> Path:
    """Resolve where the ``key -> number`` lock lives for this registry."""
    raw = str(reg.get("stable_ids_path") or STABLE_IDS_PATH)
    path = Path(raw)
    return path if path.is_absolute() else (get_repo_root() / path)


def load_stable_ids(path: Path) -> dict[str, int]:
    """Read the persisted ``key -> number`` assignment (empty when absent)."""
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    raw = payload.get("ids") if isinstance(payload, dict) else None
    if not isinstance(raw, dict):
        return {}
    ids: dict[str, int] = {}
    for key, value in raw.items():
        try:
            ids[str(key)] = int(value)
        except (TypeError, ValueError):
            continue
    return ids


def save_stable_ids(path: Path, ids: dict[str, int]) -> None:
    """Atomically persist the assignment (sorted, so diffs stay reviewable)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": STABLE_ID_SCHEMA,
        "ids": {key: ids[key] for key in sorted(ids)},
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)


def assign_stable_ids(
    cases: Iterable[BuiltCase],
    existing: dict[str, int],
) -> tuple[dict[str, int], list[str]]:
    """Assign immutable numbers: known keys keep theirs, new keys append."""
    ids = dict(existing)
    problems: list[str] = []
    used = set(ids.values())
    next_free = (max(used) + 1) if used else 1
    for case in cases:
        if case.key in ids:
            continue
        while next_free in used:
            next_free += 1
        ids[case.key] = next_free
        used.add(next_free)
        next_free += 1
    seen: dict[int, str] = {}
    for key in sorted(ids):
        number = ids[key]
        if number in seen:
            problems.append(
                f"duplicate stable_id {number}: {seen[number]!r} and {key!r}"
            )
        seen[number] = key
    return ids, problems


def apply_stable_ids(cases: Iterable[BuiltCase], ids: dict[str, int]) -> None:
    """Rewrite each case folder (and report header) to its stable number."""
    for case in cases:
        number = ids.get(case.key)
        if number is None or number == case.number:
            continue
        parts = case.folder.split("-", 2)
        rest = parts[2] if len(parts) == 3 else case.folder
        case.number = number
        case.folder = f"CASE-{number:02d}-{rest}"
        first, sep, tail = case.report.partition("\n")
        if first.startswith("# CASE-"):
            first = re.sub(r"^# CASE-\d+", f"# CASE-{number:02d}", first)
            case.report = first + sep + tail


def _check_registry_shape(reg: dict) -> list[str]:
    errors: list[str] = []
    for key in ("delivery", "benchmarks", "cases"):
        if key not in reg:
            errors.append(f"registry missing '{key}'")
    for item in reg.get("campaign_runs", []):
        for key in ("key", "dataset", "run_dir", "disposition"):
            if key not in item:
                errors.append(f"campaign_run {item.get('key', '?')} missing '{key}'")
    for case in reg.get("cases", []):
        for key in ("key", "doc", "group_by", "units", "disposition", "evidence"):
            if key not in case:
                errors.append(f"case {case.get('key', '?')} missing '{key}'")
        if case.get("group_by") not in case.get("units", {}):
            errors.append(
                f"case {case.get('key', '?')} group_by="
                f"{case.get('group_by')} has no units entry"
            )
    return errors


def _load_ledger(reg: dict) -> list[dict]:
    rel = (reg.get("benchmarks") or {}).get("ledger")
    if not rel:
        return []
    path = get_repo_root() / rel
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def _load_image_inventory(reg: dict) -> dict[str, str]:
    """Parse local image id table (`| `repo:tag` | `sha256:...` |`)."""
    rel = (reg.get("benchmarks") or {}).get("image_inventory")
    if not rel:
        return {}
    path = get_repo_root() / rel
    if not path.exists():
        return {}
    mapping: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        tag, digest = cells[0], cells[1]
        if ":" in tag and digest.startswith("sha256:") and "{" not in tag:
            mapping[tag] = digest
    return mapping


def _norm_task_id(value: str) -> str:
    s = (value or "").strip()
    if "@" in s:
        s = s.split("@", 1)[0]
    return s


def _lookup_ledger(
    ledger: list[dict],
    *,
    dataset: str,
    task_id: str,
    run_id: str,
    run_dir: Path | None,
    source_case: str = "",
) -> tuple[dict | None, dict | None]:
    """Return ``(meta_entry, run_entry)``.

    ``meta_entry`` matches intrinsic task identity (for CWE / commit / repo).
    ``run_entry`` matches only the exact ``source_case`` case_id, ``run_id``,
    or ``raw_judge_path`` under ``run_dir`` so human-intervention notes from
    older reference runs never leak onto autonomous runs.
    """
    norm_target = _norm_task_id(task_id)
    norm_source_case = (source_case or "").strip()
    run_dir_norm = _repo_rel(run_dir).lower() if run_dir else ""
    meta_candidates: list[tuple[int, dict]] = []
    run_entry: dict | None = None

    for entry in ledger:
        orun = entry.get("official_run") or {}
        e_dataset = str(orun.get("dataset") or "").strip().lower()
        e_task = _norm_task_id(str(orun.get("task_id") or ""))
        e_ident = str(orun.get("run_identity") or "")
        e_judge = str(orun.get("raw_judge_path") or "").replace("\\", "/").lower()
        e_case_id = str(entry.get("case_id") or "").strip()

        if norm_source_case and e_case_id == norm_source_case:
            run_entry = entry
        elif run_id and run_id in e_ident:
            run_entry = entry
        elif run_dir_norm and e_judge and e_judge.startswith(run_dir_norm + "/"):
            run_entry = entry

        matched = False
        if norm_target and e_task and e_task == norm_target:
            matched = True
        elif dataset and e_dataset == dataset.lower() and not norm_target:
            matched = True
        if not matched:
            continue

        score = 0
        if orun.get("status") == "passed":
            score += 4
        cwe = str(entry.get("cwe") or "")
        if CWE_RE.search(cwe):
            score += 2
        commit = str(entry.get("commit") or "")
        if COMMIT_RE.search(commit):
            score += 2
        if "reference" not in str(entry.get("case_id") or "").lower():
            score += 1
        meta_candidates.append((score, entry))

    meta_entry = None
    if meta_candidates:
        meta_candidates.sort(key=lambda item: item[0], reverse=True)
        meta_entry = dict(meta_candidates[0][1])
        cur_commit = str(meta_entry.get("commit") or "")
        cur_tv = str((meta_entry.get("official_run") or {}).get("task_version") or "")
        if not COMMIT_RE.search(cur_commit) and not COMMIT_RE.search(cur_tv):
            for _, other in meta_candidates[1:]:
                oc = str(other.get("commit") or "")
                otv = str((other.get("official_run") or {}).get("task_version") or "")
                m = COMMIT_RE.search(oc) or COMMIT_RE.search(otv)
                if m:
                    meta_entry["commit"] = m.group(0)
                    break
    return meta_entry, run_entry


def _scan_one_source_file(source: Path) -> list[str]:
    text = source.read_text(encoding="utf-8")
    text = re.sub(
        r"FORBIDDEN_SOURCE_LITERALS\s*=\s*\((?:[^)]*)\)", "", text, flags=re.S
    )
    hits: list[str] = []
    for literal in FORBIDDEN_SOURCE_LITERALS:
        if literal in text:
            hits.append(f"forbidden literal {literal!r} in {source.name}")
    return hits


def check_source_literals(source: Path) -> list[str]:
    """Scan ``source`` (and sibling modules when given the delivery facade)."""
    targets = [source]
    if source.name == "course_delivery.py" and source.parent.is_dir():
        targets = sorted(p for p in source.parent.glob("*.py") if p.is_file())
    hits: list[str] = []
    for path in targets:
        hits.extend(_scan_one_source_file(path))
    return hits


def check_registry_values(reg: dict) -> list[str]:
    """Registry must not carry field values, only paths and selectors."""
    errors: list[str] = []
    allowed_bench = {
        "root", "datasets", "selection", "history", "ledger", "image_inventory",
        "notes",
    }
    extra_bench = set(reg.get("benchmarks", {})) - allowed_bench
    if extra_bench:
        errors.append(f"benchmarks: unexpected keys {sorted(extra_bench)}")

    allowed_campaign = {
        "key", "dataset", "run_dir", "disposition", "exclude_reports", "patch_run_dir",
        "digest_run_dir", "note",
    }
    for item in reg.get("campaign_runs", []):
        extra_c = set(item) - allowed_campaign
        if extra_c:
            errors.append(f"campaign_run {item.get('key')}: unexpected keys {sorted(extra_c)}")

    allowed = {
        "key", "doc", "group_by", "units", "disposition", "secondary_docs",
        "evidence", "session",
    }
    for case in reg.get("cases", []):
        extra = set(case) - allowed
        if extra:
            errors.append(f"case {case.get('key')}: unexpected keys {sorted(extra)}")
        for item in case.get("evidence", []):
            if set(item) - {"path", "include", "dest"}:
                errors.append(f"case {case.get('key')}: unexpected evidence keys")
    return errors


def dirs_equal(left: Path, right: Path) -> bool:
    def snapshot(root: Path) -> dict[str, bytes]:
        return {
            str(p.relative_to(root)).replace("\\", "/"): p.read_bytes()
            for p in root.rglob("*") if p.is_file()
        }

    return snapshot(left) == snapshot(right)


def diff_dirs(expected: Path, actual: Path) -> list[str]:
    diffs: list[str] = []
    exp = {p.relative_to(expected): p for p in expected.rglob("*") if p.is_file()}
    act = {p.relative_to(actual): p for p in actual.rglob("*") if p.is_file()}
    for rel in sorted(set(exp) - set(act)):
        diffs.append(f"missing: {rel}")
    for rel in sorted(set(act) - set(exp)):
        diffs.append(f"extra: {rel}")
    for rel in sorted(set(exp) & set(act)):
        if exp[rel].read_bytes() != act[rel].read_bytes():
            diffs.append(f"changed: {rel}")
    return diffs
